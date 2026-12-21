import importlib.util
import sys
import unittest
import zipfile
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('wua_merge', ROOT / 'WUA_Merge_2_0.py')
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


def sample(sections=None):
    return {'hostname': 'TEST-ARM', 'sections': sections or {}, 'errors': []}


def obj(**kwargs):
    return {'properties': kwargs, 'source_key': 'test'}


def section(objects=None, commands=None):
    return {'objects': objects or [], 'commands': commands or [], 'errors': [], 'events': [], 'status': 'OK_DATA'}


class HardwareTests(unittest.TestCase):
    def test_old_log_is_unknown(self):
        self.assertEqual(mod.hardware_details(sample()), (mod.UNKNOWN,) * 5)

    def test_processors_and_disks(self):
        r = sample({'PROCESSOR': [section(objects=[obj(Name='CPU A', NumberOfCores=4, NumberOfLogicalProcessors=8), obj(Name='CPU B', NumberOfCores=6, NumberOfLogicalProcessors=12)])],
                    'DISKS': [section(objects=[obj(DriveType=3, Size=107374182400, FreeSpace=32212254720), obj(DriveType=3, Size=214748364800, FreeSpace=107374182400), obj(DriveType=4, Size=1099511627776, FreeSpace=1099511627776), obj(DriveType=2, Size=1099511627776, FreeSpace=1099511627776)])]})
        self.assertEqual(mod.hardware_details(r), ('CPU A, CPU B', 10, 20, 300, 130))

    def test_missing_disk_space_unknown(self):
        r = sample({'DISKS': [section(objects=[obj(DriveType=3, Size=100 * 1073741824)])]})
        self.assertEqual(mod.hardware_details(r)[3:], (100, mod.UNKNOWN))

    def test_incomplete_cpu_count_unknown(self):
        r = sample({'PROCESSOR': [section(objects=[obj(Name='CPU A', NumberOfCores=4, NumberOfLogicalProcessors=8), obj(Name='CPU B', NumberOfLogicalProcessors=8)])]})
        self.assertEqual(mod.hardware_details(r)[1:3], (mod.UNKNOWN, 16))


class InternetTests(unittest.TestCase):
    def commands(self, code, status, content):
        return [{'line': f'ping.exe -n 1 -w 2000 {ip}', 'exit_code': code, 'status': status, 'text': content} for ip in ('1.1.1.1', '8.8.8.8', '9.9.9.9', '208.67.222.222', '77.88.8.8')]

    def test_ping_negative_xp_exit_code_one(self):
        r = sample({'PING': [section(commands=self.commands('1', 'ERROR', 'Заданный узел недоступен.\r\n100% потерь'))]})
        self.assertEqual(mod.ping_status(r), 'Нет')

    def test_ping_success_ttl(self):
        cs = self.commands('1', 'ERROR', 'Request timed out.'); cs[0]['exit_code'] = '0'; cs[0]['status'] = 'OK_DATA'; cs[0]['text'] = 'Reply from 1.1.1.1: bytes=32 time=1ms TTL=53'
        self.assertEqual(mod.ping_status(sample({'PING': [section(commands=cs)]})), 'Есть')

    def test_ping_missing_is_unknown(self):
        cs = self.commands('1', 'ERROR', 'Заданный узел недоступен.')[:-1]
        self.assertEqual(mod.ping_status(sample({'PING': [section(commands=cs)]})), mod.UNKNOWN)

    def test_ping_uninterpretable_is_unknown(self):
        self.assertEqual(mod.ping_status(sample({'PING': [section(commands=self.commands('1', 'ERROR', 'Access denied'))]})), mod.UNKNOWN)

    def test_internet_join_and_missing(self):
        r = sample({'PING': [section(commands=[{'line':'ping.exe -n 1 1.1.1.1','text':'ping\r\n','status':'OK_DATA'}])], 'TRACERT': [section(commands=[{'line':'tracert.exe -d 1.1.1.1','text':'tracert\r\n','status':'OK_DATA'},{'line':'tracert.exe -d 8.8.8.8','text':'route','status':'OK_DATA'}])]})
        self.assertEqual(mod.internet_rows(r), [['TEST-ARM','1.1.1.1','ping\r\n','tracert\r\n'],['TEST-ARM','8.8.8.8',mod.UNKNOWN,'route']])

    def test_http_diagnostic_unchanged(self):
        r = sample({'HTTP': [section(objects=[obj(Url='http://example.test/') for _ in range(5)])]})
        tables, os_name, sysinfo = mod.build_tables(r)
        self.assertEqual(mod.make_diag(r, tables, os_name, sysinfo)[6], 'Нет')

    def test_ntp_legacy_from_registry(self):
        ntp = section(objects=[obj(Name='W32Time', State='Running', StartMode='Auto'),
                               obj(KeyPath=r'SYSTEM\CurrentControlSet\Services\W32Time\Parameters', Type='NTP'),
                               obj(KeyPath=r'SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders\NtpClient', Enabled=1)],
                      commands=[{'line': 'w32tm.exe /query /source', 'status': 'UNSUPPORTED', 'exit_code': '-2147024809', 'text': 'Unknown /query'}])
        r = sample({'NTP':[ntp]})
        tables, os_name, sysinfo = mod.build_tables(r)
        self.assertEqual(mod.make_diag(r, tables, os_name, sysinfo)[15], 'Настроена (факт синхронизации не проверен)')

    def test_ntp_access_error_remains_unknown(self):
        ntp = section(objects=[obj(Name='W32Time', State='Running', StartMode='Auto')],
                      commands=[{'line': 'w32tm.exe /query /source', 'status': 'ERROR', 'exit_code': '-2147024891', 'text': 'Access denied'}])
        r = sample({'NTP':[ntp]})
        tables, os_name, sysinfo = mod.build_tables(r)
        self.assertEqual(mod.make_diag(r, tables, os_name, sysinfo)[15], mod.UNKNOWN)



if __name__ == '__main__':
    unittest.main()
