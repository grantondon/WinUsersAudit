# WUA-RAW/1: минимальный контракт прототипа парсера

**Статус:** проект формата; текущий `WUA_Merge/raw_parser.py` — изолированный экспериментальный валидатор, **не** WUA_Merge 2.0. Этот файл уточняет `RAW_LOG_FORMAT.md`, пока полная спецификация типов/массивов не утверждена.

## Транспорт

Файл — UTF-16 little-endian с BOM (`FF FE`). Первая строка состоит ровно из `WUA-RAW<TAB>1`. Каждая физическая запись оканчивается `CRLF`; последняя тоже. Значения полей экранируются `\\\\`, `\\t`, `\\r`, `\\n`, `\\uXXXX` (один проход декодирования). Данные не должны содержать необработанных кодовых единиц U+0000...U+001F внутри поля. Неизвестные управляющие записи отклоняются.

В следующих схемах `<TAB>` означает единственный символ табуляции. Поля отделяются TAB; ни одно поле не опускается, даже пустое.

## Записи и поля в прототипе

```text
RUN_BEGIN      run_id | started_local | started_utc | hostname | collector_version
META           key | value_type | value
SECTION_BEGIN  section_id | section_name | source | started_at
QUERY          section_id | query_id | source_kind | target | request
OBJECT_BEGIN   section_id | query_id | object_id | source_key
VALUE          object_id | property | value_type | value
ARRAY_INFO     object_id | property | dimensions_and_bounds
ARRAY_ITEM     object_id | property | indices | value_type | value
OBJECT_END     object_id
COMMAND_BEGIN  section_id | command_id | command_line | started_at
COMMAND_TEXT   command_id | stream | chunk_index | text
COMMAND_END    command_id | exit_code_type | exit_code | duration_ms | status
ERROR          section_id | operation_id | object_id | property | stage | source | code | description
EVENT          section_id | severity | code | text
SECTION_END    section_id | status | objects_count | errors_count | ended_at
RUN_END        run_id | status | sections_count | ended_at | record_count
```

Имена типов записей ASCII и полностью в верхнем регистре. `stream` допускает `stdout`, `stderr`, `combined`, при этом объединённый поток нельзя представлять как раздельные stdout и stderr. Чанки начинаются с `0` и следуют подряд в пределах пары (command_id, stream). `exit_code_type`: INT с десятичным кодом или MISSING с пустым полем.

Значения `status`: `OK_DATA`, `OK_EMPTY`, `PARTIAL`, `ERROR`, `UNSUPPORTED`, `TIMEOUT`. Значения `value_type`: `STR`, `BOOL`, `INT`, `FLOAT`, `DATE`, `NULL`, `EMPTY`, `MISSING`, `ERROR`, `ARRAY`, `BYTES`. Для `NULL`, `EMPTY`, `MISSING`, `ERROR`, `ARRAY` полезная нагрузка VALUE пустая, подробности ошибки — в отдельной записи ERROR. `BOOL` — `true` или `false`. `INT` — десятичное целое без плюс-знака; `FLOAT` — десятичное число с точкой, без локализованной запятой.

**Ограничение прототипа:** формат полезной нагрузки `DATE`, `BYTES`, дополнительный COM/CIM-тип, структура `ARRAY_INFO` и строгая проверка индексов `ARRAY_ITEM` пока **не реализованы**. Нельзя считать, что их round-trip уже протестирован. До выпуска сборщика определить на опыте VBScript/WSH.

## Порядок и подсчёт

`RUN_BEGIN` обязан быть первой записью после магической строки. `RUN_END` — последняя запись. Внутри запуска секции идут последовательно, без вложения. `OBJECT_BEGIN` требует существующую QUERY той же секции; `OBJECT_END` закрывает объект. Нельзя повторно использовать object_id и command_id внутри запуска. В одной секции может быть несколько запросов и команд.

`SECTION_END.objects_count` — число закрытых OBJECT_END в секции. `SECTION_END.errors_count` — число её ERROR-записей. `RUN_END.sections_count` — число закрытых SECTION_END. `RUN_END.record_count` — число **всех** записей от RUN_BEGIN до записи непосредственно перед RUN_END (магическая строка и сам RUN_END не считаются).

Отсутствие RUN_END → неполный журнал. Некорректные поля, идентификаторы, незакрытые структуры и несовпадающие счётчики → повреждённый или несогласованный журнал. **Эти счётчики не являются криптографическим хэшем.** Частично полученные данные должны быть сохранены для диагностики и недоказанная полнота не должна трактоваться как `Нет`.

## Лимиты валидатора

Прототип валидатора имеет защитные лимиты: 64 МиБ распакованного журнала, 500 000 записей, 131 072 символа на строку. Это **не утверждённые лимиты сборщика**, их предстоит обосновать реальными измерениями. При превышении указывать явную ошибку, а не молча отрезать записи.

## Проверка

`python -m unittest discover -s tests -v` — синтетические проверки, работающие на стороне обработки. До испытаний на Windows XP SP2 / Server 2003 совместимость **не подтверждена**. Прототип не формирует XLSX и не принимает реальные ZIP из версии 1.x.
