#!/usr/bin/env python3
# WUA_Merge 2.1.4 — обработка ZIP с WUA-RAW 1 (WinUsersAudit 2.x).
# Требуется Python 3.9+ и openpyxl; на обследуемых АРМ Python не нужен.
# Совместимость с WinUsersAudit 1.x НЕ реализована.
from __future__ import annotations

import ipaddress
import re
import sys
import zipfile
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path
from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill, Alignment
from openpyxl.utils import get_column_letter

UNKNOWN = "Не определено"
SPECS = {
    "int": ["hostname", "Имя подключения", "Описание", "Индекс интерфейса", "MAC-адрес", "Состояние подключения", "TCP/IP включён", "IP-адрес", "Маска подсети", "Основной шлюз", "DNS-серверы, в порядке использования", "DHCP включён", "DHCP-сервер", "Получение аренды", "Окончание аренды"],
    "netstat": ["hostname", "Протокол", "Локальный IP-адрес", "Локальный порт", "Удалённый IP-адрес", "Удалённый порт", "Состояние", "PID", "Имя процесса", "Путь к исполняемому файлу", "Владелец процесса"],
    "route": ["hostname", "Сеть назначения", "Маска", "Следующий узел", "Имя подключения", "Индекс интерфейса", "Метрика"],
    "software": ["hostname", "Название ПО", "Версия", "Издатель", "Дата установки", "Путь установки", "Размер, КБ", "Область установки", "Пользователь", "Разрядность", "Системный компонент", "Тип выпуска"],
    "user": ["hostname", "Версия ОС", "Пользователь", "Полное имя", "Описание", "Локальная УЗ?", "SID", "Членство в локальных группах", "Пароль требуется?", "Возраст пароля", "Пароль можно изменить?", "Срок действия пароля истекает?", "Пароль просрочен?", "УЗ отключена?", "УЗ заблокирована?", "Последний вход", "Окончание действия УЗ", "Число неудачных входов", "Максимальный срок действия пароля", "Минимальная длина пароля", "Минимальный срок действия пароля", "Требования сложности пароля", "Требования неповторяемости паролей", "Порог блокировки после ошибочных входов", "Время блокировки", "Время сброса счётчика ошибочных входов"],
}
DIAG_COLUMNS = ["hostname", "Версия ОС", "Принадлежность к домену или рабочей группе", "Роль компьютера", "Многоногость", "Интернет (ping)", "Интернет (http)", "Производитель", "Модель", "Оперативная память", "Модель процессора", "Количество физических ядер", "Количество логических процессоров", "Общий объём дисков, ГБ", "Свободно на дисках, ГБ", "NTP", "Автоматическая защита сеанса", "Аудит входа в систему", "Аудит изменения политики", "Аудит событий входа в систему", "Аудит управления учетными записями", "Ошибки прав доступа"]
SHEET_SECTIONS = {"user": {"USERS", "USER_GROUPS", "ADSI_USERS", "SECURITY_POLICY"}, "int": {"NETWORK_ADAPTERS", "NETWORK_CONFIG"}, "route": {"ROUTES", "NETWORK_ADAPTERS"}, "netstat": {"NETSTAT", "PROCESSES"}, "software": {"SOFTWARE"}}
HEX4 = re.compile(r"[0-9A-Fa-f]{4}$")


def unescape(s):
    result, i = [], 0
    while i < len(s):
        c = s[i]
        if c != "\\":
            if ord(c) < 32:
                raise ValueError("неэкранированный управляющий символ")
            result.append(c)
            i += 1
            continue
        i += 1
        if i >= len(s):
            raise ValueError("обрыв escape-последовательности")
        esc = s[i]
        if esc in "trn\\":
            result.append({"t": "\t", "r": "\r", "n": "\n", "\\": "\\"}[esc])
            i += 1
        elif esc == "u" and HEX4.fullmatch(s[i+1:i+5]):
            result.append(chr(int(s[i+1:i+5], 16)))
            i += 5
        else:
            raise ValueError("некорректная escape-последовательность")
    return "".join(result)


def decode_value(typ, raw):
    if typ in {"NULL", "EMPTY", "MISSING", "ERROR"}:
        return None
    if typ == "BOOL":
        return raw.lower() == "true"
    if typ == "INT":
        try: return int(raw)
        except ValueError: return raw
    return raw


def read_raw(data: bytes):
    if len(data) > 128*1024*1024:
        raise ValueError("RAW превышает ограничение 128 МиБ")
    if not data.startswith(b"\xff\xfe"):
        raise ValueError("RAW не содержит UTF-16 LE BOM")
    text = data[2:].decode("utf-16-le", "strict")
    if not text.startswith("WUA-RAW\t1\r\n"):
        raise ValueError("неподдерживаемая версия RAW LOG")
    if not text.endswith("\r\n"):
        raise ValueError("RAW LOG оборван")
    sections, objects, metadata, errors, commands = defaultdict(list), [], {}, [], []
    active = None
    obj = None
    cmd = None
    count = 0
    section_count = 0
    done = False
    started = False
    open_ids = set()
    used_ids = set()
    closed_objects = 0
    run_status = ""
    started_at = ""
    finished_at = ""
    run_id = ""
    hostname = ""
    for number, line in enumerate(text.split("\r\n")[1:-1], 2):
        if len(line) > 1_000_000:
            raise ValueError(f"строка {number}: слишком длинная")
        cells = [unescape(x) for x in line.split("\t")]
        tag, fields = cells[0], cells[1:]
        if done:
            raise ValueError("записи после RUN_END")
        if tag == "RUN_BEGIN":
            if started or count or len(fields) != 5: raise ValueError("повтор RUN_BEGIN")
            started = True
            run_id, started_at, _, hostname, collector_version = fields
        elif tag == "META":
            if len(fields) != 3: raise ValueError("ошибка META")
            metadata[fields[0]] = decode_value(fields[1], fields[2])
        elif tag == "SECTION_BEGIN":
            if not started or active or len(fields) != 4: raise ValueError("неверный SECTION_BEGIN")
            active = {"id": fields[0], "name": fields[1], "objects": [], "commands": [], "errors": [], "events": [], "status": None}
        elif tag == "QUERY":
            if not active or len(fields) != 5: raise ValueError("QUERY вне секции")
        elif tag == "OBJECT_BEGIN":
            if not active or obj or len(fields) != 4: raise ValueError("неверный OBJECT_BEGIN")
            if fields[2] in used_ids: raise ValueError("повторный OBJECT ID")
            used_ids.add(fields[2])
            obj = {"id": fields[2], "properties": {}, "types": {}, "arrays": defaultdict(list), "source_key": fields[3], "query_id": fields[1]}
        elif tag == "VALUE":
            if not obj or len(fields) != 4: raise ValueError("VALUE вне объекта")
            if fields[0] != obj["id"]: raise ValueError("VALUE с неверным object_id")
            obj["properties"][fields[1]] = decode_value(fields[2], fields[3])
            obj["types"][fields[1]] = fields[2]
        elif tag == "ARRAY_INFO":
            if not obj or len(fields) != 3 or fields[0] != obj["id"]: raise ValueError("ARRAY_INFO вне объекта")
        elif tag == "ARRAY_ITEM":
            if not obj or len(fields) != 5 or fields[0] != obj["id"]: raise ValueError("ARRAY_ITEM вне объекта")
            obj["arrays"][fields[1]].append((int(fields[2]), decode_value(fields[3], fields[4])))
        elif tag == "OBJECT_END":
            if not obj or len(fields) != 1 or fields[0] != obj["id"]: raise ValueError("OBJECT_END без начала")
            for k, values in obj["arrays"].items():
                obj["properties"][k] = [v for _, v in sorted(values)]
            active["objects"].append(obj)
            obj = None
        elif tag == "COMMAND_BEGIN":
            if not active or cmd or len(fields) != 4: raise ValueError("COMMAND_BEGIN без секции")
            cmd = {"id": fields[1], "line": fields[2], "pieces": defaultdict(list)}
        elif tag == "COMMAND_TEXT":
            if not cmd or len(fields) != 4 or fields[0] != cmd["id"]: raise ValueError("COMMAND_TEXT без начала")
            cmd["pieces"][fields[1]].append((int(fields[2]), fields[3]))
        elif tag == "COMMAND_END":
            if not cmd or len(fields) != 5 or fields[0] != cmd["id"]: raise ValueError("COMMAND_END без начала")
            cmd["status"] = fields[4]
            cmd["exit_code"] = fields[2] if fields[1] == "INT" else None
            cmd["text"] = "".join(v for _, v in sorted(cmd["pieces"].get("combined", [])))
            if not cmd["text"]:
                cmd["text"] = "".join(v for _, v in sorted(cmd["pieces"].get("stdout", [])))
            active["commands"].append(cmd)
            cmd = None
        elif tag == "ERROR":
            if not active or len(fields) != 8: raise ValueError("ERROR вне секции")
            active["errors"].append({"operation": fields[1], "property": fields[3], "code": fields[6], "description": fields[7]})
        elif tag == "EVENT":
            if not active or len(fields) != 4: raise ValueError("EVENT вне секции")
            active["events"].append({"severity":fields[1], "code":fields[2], "text":fields[3]})
        elif tag == "SECTION_END":
            if not active or obj or cmd or len(fields) != 5: raise ValueError("SECTION_END с открытыми структурами")
            if active["id"] != fields[0]: raise ValueError("SECTION_END другой секции")
            if len(active["objects"]) != int(fields[2]) or len(active["errors"]) != int(fields[3]):
                raise ValueError("несовпадение счётчиков секции")
            active["status"] = fields[1]
            sections[active["name"]].append(active)
            active = None
            section_count += 1
        elif tag == "RUN_END":
            if active or obj or cmd or len(fields) != 5: raise ValueError("незавершённые данные при RUN_END")
            if fields[0] != run_id or int(fields[2]) != section_count or int(fields[4]) != count:
                raise ValueError("неверные счётчики RUN_END")
            run_status = fields[1]
            finished_at = fields[3]
            done = True
        else:
            raise ValueError(f"строка {number}: неизвестная запись {tag}")
        count += 1
    if not done: raise ValueError("RUN_END отсутствует")
    if not started: raise ValueError("RUN_BEGIN отсутствует")
    for group in sections.values():
        for sec in group:
            for e in sec["errors"]:
                errors.append((sec["name"], e))
            commands.extend(sec["commands"])
    return {"hostname": hostname, "run_id": run_id, "meta": metadata, "sections": sections, "errors": errors, "commands": commands, "run_status":run_status, "collector_version":collector_version, "started_at":started_at, "finished_at":finished_at}


def objs(report, sec):
    return [o["properties"] | {"_source_key": o["source_key"]} for s in report["sections"].get(sec, []) for o in s["objects"]]


def val(o, key, fallback=""):
    v = o.get(key)
    if v is None: return fallback
    if isinstance(v, bool): return "True" if v else "False"
    if isinstance(v, list): return ", ".join(str(x) for x in v if x is not None)
    return str(v)


def yn(v):
    if v is None: return UNKNOWN
    if v is True or str(v).lower() in ("true", "1"): return "Да"
    if v is False or str(v).lower() in ("false", "0"): return "Нет"
    return UNKNOWN


def _plural(n, one, few, many):
    n = abs(int(n))
    if n % 100 in (11, 12, 13, 14): return many
    if n % 10 == 1: return one
    if n % 10 in (2, 3, 4): return few
    return many


def duration(sec):
    if sec is None: return UNKNOWN
    try:
        total = max(0, int(sec))
        d, rest = divmod(total, 86400)
        h, rest = divmod(rest, 3600)
        m, s = divmod(rest, 60)
        return (f"{d} {_plural(d, 'день', 'дня', 'дней')} "
                f"{h:02d} {_plural(h, 'час', 'часа', 'часов')} "
                f"{m:02d} {_plural(m, 'минута', 'минуты', 'минут')} "
                f"{s:02d} {_plural(s, 'секунда', 'секунды', 'секунд')}")
    except (ValueError, TypeError): return UNKNOWN


def datefield(s, fallback):
    if not s: return fallback
    text = str(s).strip()
    if text[:4].isdigit() and int(text[:4]) <= 1970: return fallback
    if re.match(r"^\d{14}\.\d{6}[+-]\d{3}$", text):
        return f"{text[6:8]}.{text[4:6]}.{text[:4]} {text[8:10]}:{text[10:12]}:{text[12:14]}"
    # Windows XP ADSI may serialize a localized date in en-US.
    m = re.fullmatch(r"(\d{1,2})/(\d{1,2})/(\d{4}) (\d{1,2}):(\d{2}):(\d{2}) ([AP]M)", text, re.I)
    if m:
        month, day, year, hour, minute, second, period = m.groups()
        hr = int(hour) % 12 + (12 if period.upper() == 'PM' else 0)
        return f"{int(day):02d}.{int(month):02d}.{year} {hr:02d}:{minute}:{second}"
    return text


def adsi_date(o, key, valid_fallback):
    """Never interpret an unavailable ADSI property as 'never' or 'unlimited'."""
    if key not in o or o.get(key) is None:
        return UNKNOWN
    return datefield(o[key], valid_fallback)


def ipv4_list(values):
    result = []
    for value in (values if isinstance(values, list) else ([values] if values else [])):
        try:
            ipaddress.IPv4Address(str(value))
            result.append(str(value))
        except (ipaddress.AddressValueError, ValueError):
            pass
    return result


def ipv4_config(cfg):
    """Filter IP addresses and corresponding masks by their original array positions."""
    ips = cfg.get('IPAddress') or []
    masks = cfg.get('IPSubnet') or []
    if not isinstance(ips, list): ips = [ips]
    if not isinstance(masks, list): masks = [masks]
    pairs = []
    for i, ip in enumerate(ips):
        try:
            ipaddress.IPv4Address(str(ip))
        except (ipaddress.AddressValueError, ValueError):
            continue
        mask = str(masks[i]) if i < len(masks) and masks[i] is not None else ''
        pairs.append((str(ip), mask))
    return ', '.join(ip for ip, _ in pairs), ', '.join(mask for _, mask in pairs)


def get_inf(report):
    for o in objs(report, "SECURITY_POLICY"):
        if o.get("INF"):
            result = {}
            group = ""
            for line in str(o["INF"]).splitlines():
                line = line.strip()
                if line.startswith("[") and line.endswith("]"):
                    group = line[1:-1].lower()
                elif "=" in line and not line.startswith(";"):
                    k, v = line.split("=", 1)
                    result[(group, k.strip())] = v.strip()
            return result
    return {}


# Classic local audit policy ([Event Audit] of the exported secedit INF).
# A 1 or 3 includes auditing successful events; the Excel stores the actual
# configured mode instead of converting it to a compliance verdict.
AUDIT_POLICY_FIELDS = (
    "AuditLogonEvents",   # Аудит входа в систему (Logon Events)
    "AuditPolicyChange",  # Аудит изменения политики
    "AuditAccountLogon",  # Аудит событий входа в систему (Account Logon)
    "AuditAccountManage", # Аудит управления учетными записями
)
AUDIT_POLICY_MODES = {
    "0": "Отключён",
    "1": "Успех",
    "2": "Отказ",
    "3": "Успех и отказ",
}


def audit_policy(inf):
    """Return all four classic audit settings, retaining UNKNOWN if unavailable."""
    event_audit = {
        str(key).strip().casefold(): str(value).strip()
        for (section, key), value in inf.items()
        if str(section).strip().casefold() == "event audit" and value is not None
    }
    return [AUDIT_POLICY_MODES.get(event_audit.get(field.casefold()), UNKNOWN)
            for field in AUDIT_POLICY_FIELDS]

def password_policy(inf):
    keys = ["MaximumPasswordAge", "MinimumPasswordLength", "MinimumPasswordAge", "PasswordComplexity", "PasswordHistorySize", "LockoutBadCount", "LockoutDuration", "ResetLockoutCount"]
    result = []
    for key in keys:
        raw = inf.get(("system access", key))
        try: n = int(raw) if raw is not None else None
        except ValueError: n = None
        if n is None:
            result.append(UNKNOWN)
        elif key == "MaximumPasswordAge" and n == -1: result.append("Не ограничен")
        elif key == "PasswordComplexity": result.append(yn(n != 0))
        elif key == "PasswordHistorySize" and n == 0: result.append("Нет")
        elif key == "LockoutDuration" and n == 0: result.append("До разблокировки администратором")
        else: result.append(str(n))
    return result


def build_tables(report):
    host = report["hostname"]
    tables = {k: [] for k in SPECS}
    os_objects = objs(report, "SYSTEM")
    os = next((o for o in os_objects if "Caption" in o), {})
    sysinfo = next((o for o in os_objects if "DomainRole" in o), {})
    os_name = val(os, "Caption", UNKNOWN)
    if os.get("Version"): os_name += " / " + val(os, "Version")
    if os.get("CSDVersion"): os_name += ", " + val(os, "CSDVersion")
    interfaces = objs(report, "NETWORK_ADAPTERS")
    configs = {str(c.get("Index")): c for c in objs(report, "NETWORK_CONFIG")}
    ifnames = {}
    for a in interfaces:
        cfg = configs.get(str(a.get("Index")), {})
        # Win32_NetworkAdapter.Index is a device index, NOT a route interface index.
        # Never substitute it when InterfaceIndex is missing.
        index = next((v for v in (a.get("InterfaceIndex"), cfg.get("InterfaceIndex")) if v is not None), None)
        if index is not None and val(a, "NetConnectionID"):
            ifnames[str(index)] = val(a, "NetConnectionID")
        status = a.get("NetConnectionStatus")
        status_names = {0:"Отключено", 1:"Подключение", 2:"Подключено", 3:"Отключение", 4:"Оборудование отсутствует", 5:"Оборудование отключено", 6:"Неисправность оборудования", 7:"Сетевой кабель не подключён", 8:"Проверка подлинности", 9:"Ошибка проверки подлинности", 10:"Недопустимый адрес", 11:"Требуются учётные данные"}
        try: status_text = status_names.get(int(status), UNKNOWN)
        except (ValueError, TypeError): status_text = UNKNOWN
        ip4, masks4 = ipv4_config(cfg)
        gw4 = ', '.join(ipv4_list(cfg.get("DefaultIPGateway")))
        dns4 = ', '.join(ipv4_list(cfg.get("DNSServerSearchOrder")))
        tables["int"].append([host, val(a,"NetConnectionID"),val(a,"Description"),str(index) if index is not None else "",val(a,"MACAddress") or val(cfg,"MACAddress"),status_text,yn(cfg.get("IPEnabled")) if cfg else UNKNOWN,ip4,masks4,gw4,dns4,yn(cfg.get("DHCPEnabled")) if cfg else UNKNOWN,val(cfg,"DHCPServer"),datefield(cfg.get("DHCPLeaseObtained"),""),datefield(cfg.get("DHCPLeaseExpires"),"")])
    for route in objs(report,"ROUTES"):
        idx = val(route,"InterfaceIndex")
        tables["route"].append([host,val(route,"Destination"),val(route,"Mask"),val(route,"NextHop"),ifnames.get(idx,""),idx,val(route,"Metric1")])
    processes = {str(p.get("ProcessId")): p for p in objs(report, "PROCESSES")}
    netcmds = [c for s in report["sections"].get("NETSTAT",[]) for c in s["commands"]]
    for cmd in netcmds:
        for line in cmd["text"].splitlines():
            cols = line.split()
            if not cols or cols[0].upper() not in ("TCP", "UDP"): continue
            proto = cols[0].upper()
            if (proto == "TCP" and len(cols) < 5) or (proto == "UDP" and len(cols) < 4): continue
            loc, remote = cols[1:3]
            if loc.startswith("[") or remote.startswith("[") or ":" not in loc or ":" not in remote: continue
            lip, lp = loc.rsplit(":",1); rip, rp = remote.rsplit(":",1)
            try:
                ipaddress.IPv4Address(lip)
                if rip != "*": ipaddress.IPv4Address(rip)
            except ipaddress.AddressValueError: continue
            state = cols[3] if proto == "TCP" else ""
            pid = cols[4] if proto == "TCP" else cols[3]
            p = processes.get(pid,{})
            own = val(p,"GetOwner.User")
            if own and p.get("GetOwner.Domain"): own = val(p,"GetOwner.Domain")+"\\"+own
            tables["netstat"].append([host,proto,lip,lp,rip,rp,state,pid,val(p,"Name"),val(p,"ExecutablePath"),own])
    sid_names = {str(u.get("SID")): val(u,"Name") for u in objs(report,"USERS") if u.get("SID")}
    seen = set()
    for sw in objs(report,"SOFTWARE"):
        if "DisplayName" not in sw or not sw.get("DisplayName"): continue
        path = str(sw.get("KeyPath", ""))
        hive = str(sw.get("Hive",""))
        scope = "Компьютер" if hive in ("2147483650", "-2147483646") else "Пользователь"
        user = "Все пользователи" if scope == "Компьютер" else sid_names.get(path.split("\\",1)[0], UNKNOWN)
        date = val(sw,"InstallDate")
        if len(date) == 8 and date.isdigit(): date = date[:4]+"-"+date[4:6]+"-"+date[6:]
        rel = val(sw,"ReleaseType") or ("Дочерний компонент" if sw.get("ParentDisplayName") or sw.get("ParentKeyName") else "Приложение")
        registry_view = str(sw.get("RegistryView", ""))
        if "wow6432node" in path.casefold() or registry_view in ("32", "32-bit", "32-разрядное"):
            arch = "32-разрядное"
        elif registry_view in ("64", "64-bit", "64-разрядное"):
            arch = "64-разрядное"
        elif str(report["meta"].get("processor_architecture", "")).upper()=="AMD64":
            arch = "64-разрядное"
        elif str(report["meta"].get("processor_architecture", "")).upper()=="X86":
            arch = "32-разрядное"
        else:
            arch = UNKNOWN
        uniq = (hive,path,val(sw,"DisplayName"),val(sw,"DisplayVersion"))
        if uniq in seen: continue
        seen.add(uniq)
        tables["software"].append([host,val(sw,"DisplayName"),val(sw,"DisplayVersion"),val(sw,"Publisher"),date,val(sw,"InstallLocation"),val(sw,"EstimatedSize",UNKNOWN),scope,user,arch,yn(sw.get("SystemComponent",None) != 0) if sw.get("SystemComponent") is not None else UNKNOWN,rel])
    adsi = {val(a,"Name").casefold(): a for a in objs(report,"ADSI_USERS")}
    inf = get_inf(report)
    policy = password_policy(inf)
    memberships = defaultdict(list)
    # WMI Win32_GroupUser uses GroupComponent and PartComponent, not
    # Antecedent/Dependent as the generic association might suggest.
    for rel in objs(report,"USER_GROUPS"):
        user_ref = val(rel,"PartComponent")
        group_ref = val(rel,"GroupComponent")
        if "Win32_UserAccount" not in user_ref or "Win32_Group" not in group_ref:
            continue
        um = re.search(r'Name="([^"]+)"', user_ref)
        gm = re.search(r'Name="([^"]+)"', group_ref)
        if um and gm:
            memberships[um.group(1).casefold()].append(gm.group(1))
    for u in objs(report,"USERS"):
        name = val(u,"Name")
        a = adsi.get(name.casefold(), {})
        tables["user"].append([val(u,"Domain"),os_name,name,val(a,"FullName",val(u,"FullName",UNKNOWN)),val(u,"Description"),yn(u.get("LocalAccount")),val(u,"SID"),", ".join(dict.fromkeys(memberships.get(name.casefold(),[]))),yn(u.get("PasswordRequired")),duration(a.get("PasswordAge")),yn(u.get("PasswordChangeable")),yn(u.get("PasswordExpires")),yn(a.get("PasswordExpired")),yn(u.get("Disabled")),yn(u.get("Lockout")),adsi_date(a,"LastLogin","Не входил"),adsi_date(a,"AccountExpirationDate","Не ограничено"),val(a,"BadLoginCount",UNKNOWN),*policy])
    return tables, os_name, sysinfo


def is_access_error(error):
    """Only confirmed access-denied codes/messages count as access errors."""
    code = str(error.get("code", "")).strip()
    if code in {"5", "740", "-2147024891", "-2147024896", "-2147217405"}:
        return True
    description = str(error.get("description", "")).casefold()
    # Windows 0x80041003 WBEM_E_ACCESS_DENIED = -2147217405.
    return any(s in description for s in (
        "access is denied", "access denied", "отказано в доступе",
        "недостаточно прав", "доступ запрещен", "доступ запрещён",
    ))


def access_errors(report, sheet):
    relevant = SHEET_SECTIONS.get(sheet, {s for s, _ in report["errors"]})
    found = []
    for name, error in report["errors"]:
        if name not in relevant or not is_access_error(error):
            continue
        label = f"{name}: {error['operation']}; код {error['code']}; {error['description']}"
        if label not in found:
            found.append(label)
    # Older collector reports may contain command exit codes without an
    # ERROR entry. Recognize NTP access denial (0x80070005) from COMMAND_END.
    if sheet is None:
        for sec in report["sections"].get("NTP", []):
            for command in sec["commands"]:
                if "w32tm" in command["line"].casefold() and command["exit_code"] in {"-2147024891", "5"}:
                    label = (f"NTP: {command['line']}; код {command['exit_code']}; "
                             "отказано в доступе")
                    if label not in found:
                        found.append(label)
    # secedit.exe may return 740 without an ERROR record: its exit status is
    # captured in COMMAND_END and the next FILE error is merely 'not found'.
    if sheet is None or sheet == "user":
        for sec in report["sections"].get("SECURITY_POLICY", []):
            for command in sec["commands"]:
                if "secedit" in command["line"].casefold() and command["exit_code"] in {"740", "5"}:
                    label = f"SECURITY_POLICY: secedit /export; код {command['exit_code']}; недостаточно прав для экспорта политики"
                    if label not in found:
                        found.append(label)
    return found


def errors_for(report, sheet):
    found = access_errors(report, sheet)
    if found:
        return "; ".join(found)[:32000]
    relevant = SHEET_SECTIONS.get(sheet, {s for s, _ in report["errors"]})
    if not all(report["sections"].get(n) for n in relevant):
        return UNKNOWN
    # PARTIAL due to a disappearing process or unsupported NTP command does
    # not mean an access error or even an unknown access outcome.
    return "Нет"


def hardware_details(report):
    """Use unknown for missing legacy 2.0 data, never silently assume zero."""
    processors = objs(report, "PROCESSOR")
    if processors:
        names = list(dict.fromkeys(str(p["Name"]).strip() for p in processors if p.get("Name")))
        model = ", ".join(names) if names else UNKNOWN
        def core_total(key):
            try:
                values = [int(p[key]) for p in processors]
                return sum(values) if all(x > 0 for x in values) else UNKNOWN
            except (KeyError, ValueError, TypeError):
                return UNKNOWN
        cores = core_total("NumberOfCores")
        logical = core_total("NumberOfLogicalProcessors")
    else:
        model = cores = logical = UNKNOWN

    disks = [d for d in objs(report, "DISKS") if str(d.get("DriveType")) == "3"]
    def disk_total(property_name):
        if not disks:
            return UNKNOWN
        try:
            numbers = [int(d[property_name]) for d in disks]
            if any(n < 0 for n in numbers):
                return UNKNOWN
            return round(sum(numbers) / 1073741824)
        except (KeyError, ValueError, TypeError):
            return UNKNOWN
    return model, cores, logical, disk_total("Size"), disk_total("FreeSpace")


def ping_status(report):
    commands = [c for s in report["sections"].get("PING", []) for c in s["commands"]]
    def target(c):
        parts = c["line"].strip().split()
        return parts[-1] if parts else ""
    def valid_reply(c):
        ip = target(c)
        return (bool(re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", ip))
                and c["exit_code"] == "0" and bool(re.search(
                r"(?:Reply from|Ответ от)\s+" + re.escape(ip) + r"\s*:\s*[^\r\n]*\bTTL\s*=\s*\d+",
                c["text"], re.I)))
    if any(valid_reply(c) for c in commands):
        return "Есть"
    def known_negative(c):
        text = c.get("text", "")
        return (bool(text) and c.get("status") in ("OK_DATA", "OK_EMPTY", "ERROR")
                and bool(re.search(r"(?:100%\s*(?:loss|потер)|"
                                   r"(?:Destination|Заданный)\s+(?:host|узел|network|сеть)\s+(?:unreachable|недоступ)|"
                                   r"(?:Request timed out|Превышен интервал ожидания)|"
                                   r"(?:could not find host|Не удается обнаружить узел)|"
                                   r"(?:Reply from|Ответ от)\s+[^\r\n]*?(?:unreachable|недоступ))",
                                   text, re.I)))
    # Only the standard five distinct targets make a complete negative result.
    if len(commands) == 5 and len({target(c) for c in commands}) == 5 and all(known_negative(c) for c in commands):
        return "Нет"
    # For 2.0 command records with exit=0 but no valid TTL, all five completed
    # commands are still negative results if no exception/timeout was recorded.
    if len(commands) == 5 and len({target(c) for c in commands}) == 5 and all(c.get("status") in ("OK_DATA", "OK_EMPTY") for c in commands):
        return "Нет"
    return UNKNOWN


def internet_rows(report):
    """Align Ping/Tracert by target IP and independent HTTP checks by order.

    URL targets are intentionally NOT matched to the Ping/Tracert IPs.
    Raw HTTP has no stdout equivalent: render the captured URL, HTTP status,
    or the actual WinHTTP error (stage, code and description) if available.
    """
    addresses = {}
    for kind, field in (("PING", "ping"), ("TRACERT", "tracert")):
        for section in report["sections"].get(kind, []):
            for command in section["commands"]:
                tokens = command.get("line", "").split()
                if not tokens:
                    continue
                address = tokens[-1]
                try:
                    ipaddress.IPv4Address(address)
                except ValueError:
                    continue
                addresses.setdefault(address, {})[field] = command.get("text") or UNKNOWN

    http_checks = []
    for section in report["sections"].get("HTTP", []):
        for obj in section["objects"]:
            props = obj["properties"]
            url = props.get("Url") or obj.get("source_key") or UNKNOWN
            status = props.get("Status")
            stage = props.get("ErrorStage")
            code = props.get("ErrorCode")
            description = props.get("ErrorDescription")
            if status is not None:
                result = f"GET {url}\nHTTP {status}"
            elif stage is not None or code is not None or description is not None:
                error_details = [f"Этап: {stage or UNKNOWN}",
                                 f"Код ошибки: {code if code is not None else UNKNOWN}",
                                 f"Описание: {description if description is not None else UNKNOWN}"]
                result = f"GET {url}\n" + "\n".join(error_details)
            else:
                # In 2.0.0/2.1.0 XP RAW, only Url was recorded before
                # OBJECT_INCOMPLETE. Never manufacture an error reason.
                result = f"GET {url}\nРезультат: {UNKNOWN}"
            http_checks.append(result)

    joined = list(addresses.values())
    # Normal collection has five IP targets and five HTTP URLs.
    # A missing one must not shift another HTTP check to a different IP:
    # checks are placed strictly by sequence, not by URL/IP equality.
    count = max(len(joined), len(http_checks))
    return [[report["hostname"],
             joined[i].get("ping", UNKNOWN) if i < len(joined) else UNKNOWN,
             joined[i].get("tracert", UNKNOWN) if i < len(joined) else UNKNOWN,
             http_checks[i] if i < len(http_checks) else UNKNOWN]
            for i in range(count)]


def make_diag(report,tables,os_name,sysinfo):
    host = report["hostname"]
    domain = val(sysinfo,"Domain",UNKNOWN)
    part = sysinfo.get("PartOfDomain")
    membership = ("Домен: " if part else "Рабочая группа: ")+domain if part is not None else UNKNOWN
    role = sysinfo.get("DomainRole")
    try: role = "Контроллер домена" if int(role) in (4,5) else "Сервер" if int(role) in (2,3) else "Рабочая станция"
    except (ValueError,TypeError): role = UNKNOWN
    networks = set()
    uncertain = False
    for row in tables["int"]:
        if row[5] != "Подключено": continue
        ips = [x.strip() for x in row[7].split(",") if x.strip()]
        masks = [x.strip() for x in row[8].split(",") if x.strip()]
        if len(ips) != len(masks): uncertain=True
        for ip,mask in zip(ips,masks):
            try:
                if ipaddress.ip_address(ip).version != 4: continue
                networks.add(str(ipaddress.IPv4Network((ip,mask),strict=False)))
            except ValueError: uncertain=True
    multihomed = "Да" if len(networks)>=2 else UNKNOWN if uncertain else "Нет"
    ping_result = ping_status(report)
    http = objs(report,"HTTP")
    http_result = "Есть" if any(str(x.get("Status", "")).isdigit() and 100<=int(x["Status"])<=599 for x in http) else "Нет" if len(http)==5 and not report["sections"].get("HTTP", [{}])[0].get("errors") else UNKNOWN
    memory = UNKNOWN
    try: memory = f"{int(sysinfo.get('TotalPhysicalMemory'))/1073741824:.2f}".rstrip("0").rstrip(".")+" ГБ"
    except (ValueError,TypeError): pass
    ntp = UNKNOWN
    ntp_entries = objs(report, "NTP")
    serv = [x for x in ntp_entries if str(x.get("Name", "")).casefold() == "w32time"]
    if serv:
        state = str(serv[0].get("State", "")).casefold()
        mode = str(serv[0].get("StartMode", "")).casefold()
        if mode == "disabled":
            ntp = "Служба отключена"
        elif state in ("stopped", "paused", "stop pending"):
            ntp = "Синхронизация отсутствует"
        elif state == "running":
            ntp_commands = [c for sec in report["sections"].get("NTP", []) for c in sec["commands"]]
            source = next((c for c in ntp_commands if "/source" in c["line"].lower()), None)
            if source and source["status"] == "OK_DATA" and source["text"].strip():
                response = source["text"].strip().casefold()
                if any(marker in response for marker in (
                        "local cmos clock", "free-running system clock", "локальные часы cmos")):
                    ntp = "Синхронизация отсутствует"
                elif any(marker in response for marker in (
                        "error", "ошибка", "not running", "не запущена", "unspecified error", "0x800")):
                    ntp = UNKNOWN
                else:
                    ntp = "Синхронизация работает"
            elif source and source["status"] == "UNSUPPORTED":
                # Legacy XP/2003: w32tm /query is not a valid command.
                # Report configuration, never actual synchronization.
                def effective(key):
                    policy = next((x[key] for x in ntp_entries if x.get(key) is not None
                                   and "policies" in str(x.get("KeyPath", "")).casefold()), None)
                    if policy is not None:
                        return policy
                    return next((x[key] for x in ntp_entries if x.get(key) is not None), None)
                kind = str(effective("Type") or "").casefold()
                enabled = effective("Enabled")
                if kind == "nosync":
                    ntp = "Синхронизация отключена"
                elif kind in ("ntp", "allsync", "nt5ds") and str(enabled) == "1":
                    ntp = "Настроена (факт синхронизации не проверен)"
                else:
                    ntp = UNKNOWN
    session = UNKNOWN
    # Check HKLM machine inactivity policy first, then current user's SID.
    session_objects = objs(report,"SESSION_LOCK")
    system_policy = next((o for o in session_objects if "InactivityTimeoutSecs" in o), {})
    try:
        secs = int(system_policy.get("InactivityTimeoutSecs"))
    except (ValueError,TypeError):
        secs = 0
    if secs > 0:
        session = f"Включена ({secs} сек., блокировка по бездействию)"
    else:
        # Do not silently substitute settings of another loaded account.
        interactive = val(sysinfo,"UserName").split("\\")[-1].casefold()
        matching = [u for u in objs(report,"USERS") if val(u,"Name").casefold()==interactive]
        sid = val(matching[0],"SID") if len(matching)==1 else ""
        desktop = [o for o in session_objects
                   if sid and str(o.get("KeyPath", "")).casefold().startswith(sid.casefold()+"\\")]
        # Policy key wins over Control Panel key; neither is assumed when absent.
        normal = next((o for o in desktop if "\\control panel\\desktop" in str(o.get("KeyPath", "")).casefold()
                       and "\\software\\policies\\" not in str(o.get("KeyPath", "")).casefold()), {})
        policy = next((o for o in desktop if "\\software\\policies\\" in str(o.get("KeyPath", "")).casefold()), {})
        def effective(k):
            return policy[k] if policy.get(k) is not None else normal.get(k)
        active, secure, timeout = effective("ScreenSaveActive"), effective("ScreenSaverIsSecure"), effective("ScreenSaveTimeOut")
        if active is not None and secure is not None and timeout is not None:
            try:
                seconds = int(timeout)
                if str(active)=="1" and str(secure)=="1" and seconds>0:
                    session = f"Включена ({seconds} сек., пароль)"
                else:
                    session = "Не настроена"
            except (TypeError,ValueError):
                pass
    hardware = hardware_details(report)
    diag = [host,os_name,membership,role,multihomed,ping_result,http_result,val(sysinfo,"Manufacturer",UNKNOWN),val(sysinfo,"Model",UNKNOWN),memory,*hardware,ntp,session,*audit_policy(get_inf(report)),errors_for(report,None)]
    return diag


def safe(s):
    s = str(s) if s is not None else ""
    return "'"+s if s.startswith(("=","+","-","@")) else s


def new_sheet(wb,name,columns):
    sheet=wb.create_sheet(name)
    sheet.freeze_panes="A2"
    sheet.append(columns)
    for cell in sheet[1]:
        cell.font=Font(bold=True)
        cell.fill=PatternFill("solid", fgColor="D9EAF7")
    sheet.column_dimensions["A"].width=32
    for i in range(2,len(columns)+1): sheet.column_dimensions[get_column_letter(i)].width=24
    return sheet


def main():
    base=Path(__file__).resolve().parent
    paths=sorted(base.rglob("*.zip"))
    wb=Workbook()
    wb.remove(wb.active)
    sheets={}
    for kind,cols in SPECS.items(): sheets[kind]=new_sheet(wb,kind,["Папка",*cols,"Ошибки прав доступа"])
    sheets["diag"]=new_sheet(wb,"diag",["Папка",*DIAG_COLUMNS])
    sheets["Internet"]=new_sheet(wb,"Internet",["Папка", "hostname", "Ping", "Tracert", "HTTP"])
    for letter in ("C", "D", "E"):
        sheets["Internet"].column_dimensions[letter].width = 65
    stats=Counter()
    messages=[]
    hosts=set()
    for path in paths:
        rel="" if path.parent==base else path.parent.relative_to(base).as_posix()
        try:
            with zipfile.ZipFile(path) as archive:
                entries=[x for x in archive.infolist() if not x.is_dir() and x.filename.lower().endswith("_raw.log")]
                if not entries:
                    stats["skip"] += 1
                    messages.append(("Пропущено", path.name, "", "ZIP не содержит *_raw.log (не архив обследования)"))
                    continue
                if len(entries)!=1: raise ValueError("ожидается один *_raw.log внутри ZIP")
                entry=entries[0]
                if entry.file_size>128*1024*1024: raise ValueError("RAW слишком большой")
                if entry.filename.startswith("/") or "\\" in entry.filename or ".." in entry.filename.split("/"):
                    raise ValueError("опасный путь RAW LOG внутри ZIP")
                if len(archive.infolist()) > 100:
                    raise ValueError("слишком много элементов ZIP")
                if entry.compress_size and entry.file_size / entry.compress_size > 1000:
                    raise ValueError("слишком высокий коэффициент сжатия ZIP")
                report=read_raw(archive.read(entry))
            if Path(entry.filename).name.casefold() != (report["hostname"] + "_raw.log").casefold():
                raise ValueError("имя RAW LOG не соответствует hostname")
            hosts.add(report["hostname"])
            tables,os_name,sysinfo=build_tables(report)
            for kind,rows in tables.items():
                access=errors_for(report,kind)
                for row in rows:
                    sheets[kind].append([safe(rel),*(safe(v) for v in row),safe(access)])
                    stats[kind]+=1
            for internet_row in internet_rows(report):
                sheets["Internet"].append([safe(rel), *(safe(v) for v in internet_row)])
                row_number = sheets["Internet"].max_row
                for column in (3, 4, 5):
                    sheets["Internet"].cell(row=row_number, column=column).alignment = Alignment(wrap_text=True, vertical="top")
                stats["Internet"] += 1
            sheets["diag"].append([safe(rel),*(safe(v) for v in make_diag(report,tables,os_name,sysinfo))])
            stats["diag"]+=1
            stats["ok"]+=1
            warn_count=sum(1 for series in report["sections"].values() for sec in series for ev in sec["events"] if ev["severity"]=="WARN")
            for secname,series in report["sections"].items():
                for sec in series:
                    if sec["status"] not in ("OK_DATA", "OK_EMPTY"):
                        messages.append(("Внимание", path.name, secname,
                                         f"Статус раздела: {sec['status']}"))
            messages.append(("Успешно",path.name,"",f"RAW прочитан; компьютер: {report['hostname']}; сбор: {report['started_at']}; run_id: {report['run_id']}; статус: {report['run_status']}; ошибок: {len(report['errors'])}; предупреждений: {warn_count}"))
        except Exception as exc:
            stats["fail"]+=1
            messages.append(("Ошибка",path.name,"",f"{type(exc).__name__}: {exc}"))
    summary=wb.create_sheet("summary")
    for row in (["Сводка WUA_Merge"],["Дата и время формирования",datetime.now().strftime("%Y-%m-%d %H:%M:%S")],["Найдено ZIP",len(paths)],["Успешно обработано ZIP",stats["ok"]],["Архивов с ошибками",stats["fail"]],["Пропущено ZIP без RAW",stats["skip"]],["Уникальных компьютеров",len(hosts)],[],["Лист","Собрано строк","Создано листов"]): summary.append(row)
    for kind in (*SPECS,"diag","Internet"): summary.append([kind,stats[kind],1])
    summary.append([])
    summary.append(["Статус","ZIP","Раздел RAW","Сообщение"])
    for row in messages: summary.append(list(row))
    for sh in sheets.values(): sh.auto_filter.ref=sh.dimensions
    output=base/"WUA_Merge.xlsx"
    wb.save(output)
    print(f"Отчёт: {output}\nАрхивов обработано: {stats['ok']}\nПропущено: {stats['skip']}\nОшибок обработки: {stats['fail']}")
    return 0 if stats["ok"] else 1


if __name__=="__main__":
    sys.exit(main())