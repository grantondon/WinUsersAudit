# WUA-RAW/1 — действующий формат журналов версии 2.x

**Статус:** реализован в `WinUsersAudit_2_0.vbs` и `WUA_Merge_2_0.py` версии 2.1.1. При расхождениях этой справки с реализацией источник истины — код обоих компонентов; изменения протокола требуют совместимого обновления.

## Транспорт

- `<hostname>_raw.log` — UTF-16 LE c BOM (`FF FE`), разделитель записей CRLF.
- Первая строка: `WUA-RAW<TAB>1`. Каждая строка ниже — одна запись с полями, разделёнными TAB.
- Экранирование содержимого текстовых полей: `\\` → `\\\\`, TAB → `\\t`, CR → `\\r`, LF → `\\n`, иные управляющие символы U+0000–U+001F → `\\uXXXX`.
- Поле не удаляется из записи из-за пустого значения. Идентификаторы записи — ASCII; содержимое Unicode.

## Новые разделы 2.1.1

- `PROCESSOR` — WMI `Win32_Processor`, все доступные исходные свойства, включая `Name`, `Manufacturer`, `NumberOfCores`, `NumberOfLogicalProcessors`, `MaxClockSpeed`, `Architecture`.
- `DISKS` — WMI `Win32_LogicalDisk`, свойства `DeviceID`, `DriveType`, `Size`, `FreeSpace`, `FileSystem`.
- Синтаксис протокола и набор типов строк не изменились; 2.1.1 Merge принимает архивы 2.0.0 без этих разделов.

## HTTP (добавление 2.1.1)

Для каждого HTTP URL в `HTTP` создаётся закрытый объект, содержащий исходный `Url`. Успешная проверка содержит `Status`. При ошибке WinHTTP сохраняются `ErrorStage`, `ErrorCode`, `ErrorDescription` и отдельная запись `ERROR`, с указанием URL в поле `property`. Значение HTTP не привязывается к IP-адресам Ping/Tracert. Состав записей `WUA-RAW/1` не изменялся, старые версии RAW поддерживаются.

## Записи

| Запись | Поля после тега | Значение |
|---|---|---|
| `RUN_BEGIN` | run_id, started_local, started_utc, hostname, collector_version | Начало запуска |
| `META` | key, type, value | Метаданные |
| `SECTION_BEGIN` | section_id, name, source, started_at | Начало раздела |
| `QUERY` | section_id, query_id, source_kind, target, request | WMI/другой запрос |
| `OBJECT_BEGIN` | section_id, query_id, object_id, source_key | Начало объекта |
| `VALUE` | object_id, property, type, value | Значение свойства |
| `ARRAY_INFO` | object_id, property, bounds | Массив |
| `ARRAY_ITEM` | object_id, property, index, type, value | Элемент массива |
| `OBJECT_END` | object_id | Конец объекта |
| `COMMAND_BEGIN` | section_id, command_id, command_line, started_at | Начало команды |
| `COMMAND_TEXT` | command_id, stream, chunk_index, text | Вывод команды |
| `COMMAND_END` | command_id, exit_code_type, code, duration_ms, status | Результат команды |
| `ERROR` | section_id, operation_id, object_id, property, stage, source, code, description | Зарегистрированная ошибка |
| `EVENT` | section_id, severity, code, text | Диагностическое событие |
| `SECTION_END` | section_id, status, objects_count, errors_count, ended_at | Конец раздела |
| `RUN_END` | run_id, status, sections_count, ended_at, record_count | Конец запуска |

Типы `VALUE`: `STR`, `BOOL`, `INT`, `FLOAT`, `DATE`, `NULL`, `EMPTY`, `MISSING`, `ERROR`, `ARRAY` (часть типов не возникает на каждом хосте).

Статусы: `OK_DATA`, `OK_EMPTY`, `PARTIAL`, `ERROR`, `UNSUPPORTED`, `TIMEOUT`. `RUN_END` отражает состояние запуска. Ненулевой код отдельной команды не обязательно означает ошибку сборщика: например, недоступность сетевого узла фиксируется как результат проверки.

## Контроль целостности

Агрегатор проверяет версию, BOM, закрытие записей `RUN_END`, структуру секций и объектов, счётчики записей, границы ZIP и наличие одного RAW. При ошибках ZIP попадает в сводку как неуспешный; архив без RAW пропускается как посторонний.

Это **логическая проверка структуры**, не криптографическое подтверждение достоверности источника.

## Совместимость

`WUA_Merge_2_0.py` обрабатывает только `WUA-RAW/1`. Файлы CSV/ZIP версии 1.x не поддерживаются. Для сохранения совместимости между компонентами не переименовывайте секции и поля без синхронного изменения Merge.