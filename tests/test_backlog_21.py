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


class CollectorHttpContractTests(unittest.TestCase):
    def test_http_procedure_closes_object_and_records_com_errors(self):
        source = (ROOT / 'WinUsersAudit_2_0.vbs').read_text(encoding='utf-16')
        procedure = source.split('Sub HttpQuery(url)', 1)[1].split('End Sub', 1)[0]
        self.assertIn('On Error Resume Next', procedure)
        self.assertIn('FinishObject id', procedure)
        for stage in ('HTTP_CREATE', 'HTTP_TIMEOUTS', 'HTTP_REDIRECTS',
                      'HTTP_OPEN', 'HTTP_SEND', 'HTTP_STATUS'):
            self.assertIn('"' + stage + '"', procedure)
        failure = source.split('Sub RecordHttpFailure(', 1)[1].split('End Sub', 1)[0]
        for field in ('ErrorStage', 'ErrorCode', 'ErrorDescription'):
            self.assertIn('"' + field + '"', failure)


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
        self.assertEqual(mod.internet_rows(r), [['TEST-ARM','ping\r\n','tracert\r\n',mod.UNKNOWN],['TEST-ARM',mod.UNKNOWN,'route',mod.UNKNOWN]])

    def test_http_results_five_rows_and_same_address_ping_tracert(self):
        targets = ['1.1.1.1', '8.8.8.8', '9.9.9.9', '208.67.222.222', '77.88.8.8']
        ping = [dict(line='ping.exe -n 1 ' + ip, text=f'PING {ip}\r\n') for ip in targets]
        # Traceroute arrives in a different order; must still match each IP.
        tracert = [dict(line='tracert.exe -d ' + ip, text=f'TRACERT {ip}\r\n') for ip in reversed(targets)]
        http = [obj(Url=f'http://probe{i}.test/', Status=200+i) for i in range(5)]
        r = sample({'PING':[section(commands=ping)], 'TRACERT':[section(commands=tracert)], 'HTTP':[section(objects=http)]})
        rows = mod.internet_rows(r)
        self.assertEqual(len(rows), 5)
        for i, ip in enumerate(targets):
            self.assertEqual(rows[i][0], 'TEST-ARM')
            self.assertIn(f'PING {ip}', rows[i][1])
            self.assertIn(f'TRACERT {ip}', rows[i][2])
            self.assertEqual(rows[i][3], f'GET http://probe{i}.test/\nHTTP {200+i}')

    def test_http_winhttp_error_with_stage_and_code(self):
        r = sample({'HTTP': [section(objects=[obj(Url='http://fail.test/', ErrorStage='HTTP_SEND',
                                              ErrorCode='-2147012894', ErrorDescription='Operation timed out')])]})
        rows = mod.internet_rows(r)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][1:3], [mod.UNKNOWN, mod.UNKNOWN])
        self.assertIn('GET http://fail.test/', rows[0][3])
        self.assertIn('HTTP_SEND', rows[0][3])
        self.assertIn('-2147012894', rows[0][3])
        self.assertIn('Operation timed out', rows[0][3])

    def test_http_legacy_xp_incomplete_remains_unknown(self):
        r = sample({'HTTP': [section(objects=[obj(Url='http://old.test/')])]})
        self.assertEqual(mod.internet_rows(r)[0][3],
                         'GET http://old.test/\nРезультат: Не определено')

    def test_http_more_checks_than_ping_keeps_every_http(self):
        r = sample({'PING': [section(commands=[{'line':'ping.exe 1.1.1.1', 'text':'first'}])],
                    'HTTP': [section(objects=[obj(Url=f'http://u{i}.test/', Status=200) for i in range(5)])]})
        rows = mod.internet_rows(r)
        self.assertEqual(len(rows), 5)
        self.assertEqual(rows[0][1], 'first')
        self.assertEqual(rows[4][1], mod.UNKNOWN)
        self.assertIn('u4.test', rows[4][3])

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





class CollectorXpProcessorQueryRegressionTests(unittest.TestCase):
    def test_select_all_processor_fields_for_xp_wmi(self):
        collector = (Path(__file__).resolve().parents[1] / "WinUsersAudit_2_0.vbs").read_text(encoding="utf-16")
        self.assertIn('WmiQuery "SELECT * FROM Win32_Processor"', collector)
        self.assertNotIn('SELECT Name, Manufacturer, NumberOfCores, NumberOfLogicalProcessors, MaxClockSpeed, Architecture FROM Win32_Processor', collector)



class ClassicAuditPolicyTests(unittest.TestCase):
    def make_report(self, inf):
        return sample({'SECURITY_POLICY': [section(objects=[obj(INF=inf)])]})

    def test_all_four_audit_values_from_secedit(self):
        inf = ('[System Access]\r\nPasswordComplexity = 1\r\n'
               '[Event Audit]\r\n'
               'AuditLogonEvents = 3\r\n'
               'AuditPolicyChange = 1\r\n'
               'AuditAccountLogon = 2\r\n'
               'AuditAccountManage = 0\r\n')
        report = self.make_report(inf)
        parsed = mod.get_inf(report)
        self.assertEqual(mod.audit_policy(parsed),
                         ['Успех и отказ', 'Успех', 'Отказ', 'Отключён'])
        tables, os_name, sysinfo = mod.build_tables(report)
        diag = mod.make_diag(report, tables, os_name, sysinfo)
        self.assertEqual(diag[-5:-1],
                         ['Успех и отказ', 'Успех', 'Отказ', 'Отключён'])
        self.assertEqual(diag[-1], 'Нет')  # Security policy section is present; no access error.
        self.assertEqual(len(diag), len(mod.DIAG_COLUMNS))

    def test_audit_success_modes_include_one_and_three(self):
        for code in ('1', '3'):
            results = mod.audit_policy({('event audit', 'AuditLogonEvents'): code})
            self.assertEqual(results[0], mod.AUDIT_POLICY_MODES[code])

    def test_missing_or_invalid_audit_value_is_unknown(self):
        self.assertEqual(mod.audit_policy({}), [mod.UNKNOWN] * 4)
        inf = {('event audit', 'AuditLogonEvents'): '9',
               ('event audit', 'AuditPolicyChange'): 'not a number',
               ('event audit', 'AuditAccountLogon'): ' 1 '}
        self.assertEqual(mod.audit_policy(inf),
                         [mod.UNKNOWN, mod.UNKNOWN, 'Успех', mod.UNKNOWN])

    def test_case_insensitive_inf_fields_and_unrelated_sections(self):
        inf = {('EVENT AUDIT', 'auditlogonevents'): '1',
               ('system access', 'AuditPolicyChange'): '3'}
        self.assertEqual(mod.audit_policy(inf),
                         ['Успех', mod.UNKNOWN, mod.UNKNOWN, mod.UNKNOWN])

    def test_diag_audit_columns_preserve_access_errors_last(self):
        self.assertEqual(mod.DIAG_COLUMNS[-5:],
                         ['Аудит входа в систему', 'Аудит изменения политики',
                          'Аудит событий входа в систему',
                          'Аудит управления учетными записями',
                          'Ошибки прав доступа'])
        r = self.make_report('[Event Audit]\r\nAuditLogonEvents = 1\r\n')
        tables, os_name, sysinfo = mod.build_tables(r)
        self.assertEqual(mod.make_diag(r, tables, os_name, sysinfo)[-5:-1],
                         ['Успех', mod.UNKNOWN, mod.UNKNOWN, mod.UNKNOWN])


if __name__ == '__main__':
    unittest.main()