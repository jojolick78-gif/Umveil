# Umveil

🌐 **Русский** · [English](README.en.md) · [Español](README.es.md) · [Français](README.fr.md) · [Italiano](README.it.md)

**Umveil** — настольная лаборатория анализа программного обеспечения для Windows.

Цель проекта — объединить в одном приложении безопасный анализ файлов, определение форматов, декомпиляцию, статический анализ безопасности и контролируемый динамический анализ.

> Важно: Umveil не запускает исследуемые файлы при первичном анализе. Неизвестные и потенциально опасные программы в будущем будут запускаться только в изолированной среде.

## Текущий статус

Начальная основа проекта:

- [x] WPF-приложение на C# / .NET 10.
- [x] Настройка оформления: Windows 7 Aero, тёмная и классическая темы, 4 акцентных цвета, масштаб интерфейса и ширина навигации.
- [x] Сохранение языка и параметров внешнего вида в `%LOCALAPPDATA%/Umveil/settings.json` с атомарной записью.
- [x] Выбор файла и перетаскивание файла в окно.
- [x] Определение нескольких распространённых форматов по сигнатурам.
- [x] SHA-256, размер, путь и дата изменения.
- [x] Первичный разбор заголовков Windows PE.
- [x] Чтение ELF32/ELF64: порядок байтов, ABI, архитектура, тип файла, точка входа, секции и сегменты.
- [x] Структурные сигналы ELF: сегменты/секции W+X, исполняемый стек и диапазоны за пределами файла.
- [x] Определение архитектуры, подсистемы, точки входа и секций PE.
- [x] Чтение PE import/export directories: DLL, импортируемые функции, ordinal imports, exports и forwarded exports.
- [x] Первичные статические API-сигналы по импортам PE с объяснением и пометкой для ручной проверки.
- [x] Структурные PE-проверки: RWX-секции, ASLR/DEP/CFG-флаги, точка входа, пересечения и выход секций за границы файла, отсутствие встроенного сертификата и overlay-сигналы.
- [x] Нативное дизассемблирование Windows PE x86/x64: точка входа и экспортированные функции (линейный ограниченный проход), карта прямых и косвенных call-ссылок в исследованных диапазонах.
- [x] Обнаружение CLR-заголовка как признака .NET-сборки.
- [x] Декомпиляция управляемых .NET-сборок в C# через движок ILSpy.
- [ ] Декомпиляторы Java/Kotlin bytecode, Python bytecode и нативный псевдокод.
- [x] Эвристический анализ поддерживаемых исходников с rule ID, строкой, доказательным фрагментом и рекомендацией.
- [ ] Полный AST/data-flow анализ, interprocedural taint analysis и полноценный граф вызовов.
- [ ] Изолированная динамическая лаборатория на отдельной disposable VM.
- [ ] Мониторинг сетевых и системных действий внутри VM.
- [x] Экспорт JSON и самостоятельного HTML-отчёта.
- [ ] ИИ-помощник с привязкой объяснений к доказательствам.
- [x] Просмотр ZIP/JAR/APK без извлечения; проверка path traversal и высокой степени сжатия.
# Добавлено
- [ ] Создания исходноко кода и структуры файлов.

## Языки интерфейса

Поддерживаемые языки интерфейса:

- Русский (Русский)
- Испанский (Español) 
- Американский английский (English — United States)
- Французский (Français)
- Итальянский (Italiano)

## Многоязычная архитектура

Само настольное приложение и общее ядро сейчас написаны на C#/.NET. Но Umveil не ограничен одним языком разработки: отдельные анализаторы и декомпиляторы можно реализовывать на C++, Rust, Python, Java, Go и других языках, подключая их через адаптеры внешних инструментов и структурированный обмен данными.

Язык, на котором написан модуль Umveil, не ограничивает языки исследуемых программ. Поддержка каждого формата будет добавляться отдельным движком и отмечаться как реализованная только после фактической проверки.

Планируемые направления: Java/Kotlin bytecode, Python bytecode, нативные бинарники C/C++/Rust/Go и другие форматы.

## Технологии

- C# и .NET 10.
- WPF для интерфейса Windows.
- Библиотека Umveil.Core для логики анализа.
- ICSharpCode.Decompiler (ILSpy) для декомпиляции .NET.
- Iced для декодирования и форматирования нативных x86/x64 инструкций.
- Модульная архитектура с интерфейсами для будущих движков.

## Запуск

На Windows самый простой способ собрать проект — дважды щёлкнуть файл build.bat в корне репозитория. Скрипт проверяет наличие .NET 10 SDK, восстанавливает NuGet-пакеты и собирает Release-версию.

Вручную через PowerShell:

```powershell
dotnet restore .\Umveil.sln
dotnet build .\Umveil.sln -c Release
dotnet run --project .\src\Umveil.App\Umveil.App.csproj
```

## Примечание о декомпиляции

Первая версия декомпилятора поддерживает управляемые .NET-сборки (обычно EXE и DLL с CLR-заголовком). Декомпилированный C# — это восстановленное представление IL-кода, а не гарантированно точная копия исходного проекта. Размер входного файла ограничен 128 MiB.

## Принципы безопасности

1. Первичный анализ работает в режиме чтения и не исполняет исследуемый файл.
2. Парсеры считают содержимое файла недоверенными данными и проверяют границы перед чтением.
3. Декомпиляция отделена от запуска программы.
4. Динамический анализ будет добавлен только через изолированную виртуальную машину или эквивалентную песочницу.
5. Результаты сканирования будут содержать доказательства и уровень уверенности; эвристическое совпадение не называется подтверждённой уязвимостью.

Подробнее: [Архитектура](docs/ARCHITECTURE.md). Проверки PE-парсера: [Umveil.SelfTest](tests/Umveil.SelfTest/Umveil.SelfTest.csproj). Copilot review: [инструкция](docs/COPILOT_REVIEW.md).


## Implemented analysis workflows

- [x] Heuristic source-code review for C#, Java, Kotlin, Python, JavaScript/TypeScript, Go, Rust, C/C++, PowerShell, PHP, Ruby, Swift, SQL and shell scripts. Findings include a rule ID, severity, line number, evidence excerpt, confidence and recommendation.
- [x] ZIP/JAR/APK central-directory listing without extraction. ZIP entry paths are checked for traversal/rooted paths and extreme compression ratios.
- [x] Offline JSON and standalone HTML reports with file metadata, PE sections/imports/exports, API indicators, source findings, archive entries and notes.
- [x] English, Russian, Spanish, French and Italian interface selection.

The source scanner is intentionally heuristic: it does not build full language ASTs, perform interprocedural taint analysis, or prove exploitability. Archive inspection reads metadata only; it does not unpack files or inspect compressed content.

## Remaining roadmap

- [ ] Full language parsers, control-flow/data-flow analysis, and interprocedural call graphs.
- [ ] Java/Kotlin bytecode and Python bytecode decompilation engines.
- [ ] Native decompilation into C-like pseudocode (current x86/x64 feature is disassembly only).
- [ ] A separately provisioned, disposable virtual-machine laboratory with snapshots and isolation checks.
- [ ] Explicitly enabled VM network telemetry and system-event collection.
- [ ] Evidence-grounded AI explanations. No cloud/API assistant is included at this stage.

Dynamic analysis is not performed on the Windows host. Do not execute unknown samples manually from the application directory.
