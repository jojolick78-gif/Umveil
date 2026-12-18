# Umveil

🌐 [English](README.md) · [Русский](README.ru.md) · **Español** · [Français](README.fr.md) · [Italiano](README.it.md)

[Matrix de compatibilidad de formatos e idiomas](docs/SUPPORT_MATRIX.md)

**Umveil** es un entorno de escritorio para el análisis estático de software en Windows. Analiza estructuralmente archivos PE, ELF y Mach-O, incluidos los binarios thin y fat/universales, y extrae cadenas ASCII y texto del rango ASCII codificado en UTF-16LE en flujo hasta 50 GiB por archivo y calcula la entropía de Shannon y la distribución de bytes. Muestra el progreso, permite cancelar el análisis de forma cooperativa y no ejecuta los archivos analizados.

Reúne inspección segura de archivos, identificación de formatos, análisis de PE/ELF, descompilación de .NET, revisión heurística de código fuente y generación de informes. Durante la inspección normal no se ejecutan los archivos analizados.

> **Importante:** Umveil todavía no incluye un entorno aislado para análisis dinámico. No ejecutes muestras desconocidas en tu sistema principal.

## Funciones implementadas

- [x] Aplicación WPF para C# / .NET 10.
- [x] Temas Windows 7 Aero, oscuro y clásico; cuatro colores de acento; escala del espacio de trabajo y ancho de la barra lateral.
- [x] Guardado automático del idioma y la apariencia en `%LOCALAPPDATA%/Umveil/settings.json`.
- [x] Selección y arrastrar y soltar archivos; identificación de formatos comunes mediante firmas.
- [x] Hash SHA-256 y metadatos básicos del archivo.
- [x] Análisis de Windows PE: arquitectura, subsistema, punto de entrada y secciones.
- [x] Análisis de imports/exports PE: DLL, funciones importadas, imports por ordinal, exports y exports reenviados.
- [x] Indicadores heurísticos de API basados en imports PE, con explicaciones y avisos para revisión manual.
- [x] Comprobaciones PE: secciones RWX, indicadores ASLR/DEP/CFG, ubicación del punto de entrada, rangos de secciones inválidos o solapados, metadatos de certificados, datos overlay y límites de `SizeOfHeaders`. La revisión estructural se ejecuta en Rust si está disponible la DLL nativa y dispone de una alternativa C#.
- [x] Desensamblado nativo limitado x86/x64 de Windows PE para el punto de entrada y funciones exportadas. Las llamadas directas/indirectas se separan de los destinos de saltos condicionales/incondicionales, y un CFG parcial y limitado muestra bloques básicos y sucesores observados en cada rango decodificado. Para rangos x64 `RUNTIME_FUNCTION` completamente decodificados, sin saltos indirectos, destinos directos externos ni manejadores unwind no modelados, la alcanzabilidad se calcula desde la entrada de la función; las rutas sin resolver y los rangos incompletos permanecen como `Unknown`. Una vista experimental de pseudocódigo C traduce un subconjunto limitado de movimientos, aritmética, comparaciones, llamadas, saltos y retornos, manteniendo explícitos los registros y las banderas; las instrucciones no compatibles permanecen como comentarios de ensamblador. El recorrido lineal puede incluir bytes inalcanzables o datos; no reconstruye el código fuente original ni es un descompilador completo. También se añadió una vista lineal acotada del punto de entrada para ELF32/ELF64 little-endian x86/x64 (solo cuando se mapea a bytes de archivo de un `PT_LOAD` ejecutable) y Mach-O thin x86/x64 (solo cuando `LC_MAIN` se mapea a un segmento ejecutable). Cada vista está limitada a 4 KiB / 512 instrucciones, enumera referencias observadas a llamadas/saltos y vuelve a verificar SHA-256. También se genera un CFG limitado de bloques básicos a partir de saltos directos y aristas de continuación observadas dentro de la ventana decodificada; los destinos indirectos siguen sin resolverse. No es un CFG completo de funciones ni un descompilador. Mach-O universal, ELF big-endian y otras arquitecturas siguen siendo solo inspección estructural. La vista ELF también incluye hasta 16 funciones `STT_FUNC` con nombre y tamaño definido procedentes de las tablas dinámica `SHT_DYNSYM` y estática `SHT_SYMTAB`, siempre que cada función quede completamente dentro de un rango `PT_LOAD` ejecutable respaldado por el archivo; las funciones eliminadas al quitar símbolos o sin nombre no se descubren. La vista de Mach-O thin también incluye hasta 16 símbolos `N_SECT` con nombre de las secciones `__text`; como nlist no almacena tamaños de función, cada vista se limita por la dirección del siguiente símbolo o por el final de la sección, sin que ello confirme el límite real de una función.
- [x] Análisis ELF32/ELF64 de solo lectura: orden de bytes, ABI, arquitectura, tipo de archivo, punto de entrada, secciones y cabeceras de programa. Los recuentos extendidos de secciones y cabeceras de programa, así como el índice de la tabla de nombres de sección, se resuelven mediante la cabecera de sección cero. Se valida el tamaño completo declarado de las tablas; el análisis está limitado a 4.096 secciones y 1.024 cabeceras de programa. La tabla de nombres de sección puede leerse aunque su cabecera quede fuera del límite de secciones mostradas.
- [x] Metadatos dinámicos ELF: dependencias de bibliotecas mediante `DT_NEEDED` y análisis acotado de símbolos mediante `SHT_DYNSYM` validada o `PT_DYNAMIC` / `DT_SYMTAB`; el recuento se obtiene de `DT_HASH` o de un recorrido limitado de `DT_GNU_HASH`.
- [x] Inspección acotada de relocaciones ELF `REL` / `RELA` basadas en secciones: valida tamaños y rangos, resuelve las tablas `SYMTAB` / `DYNSYM` vinculadas y la sección de destino, y muestra desplazamiento, tipo de relocation para i386/x86-64/ARM/AArch64/RISC-V y nombre del símbolo. Informa addends `RELA` con signo; límite de visualización: 8.192 entradas.
- [x] Inspección de relocaciones ELF dinámicas mediante `PT_DYNAMIC`: `DT_REL`, `DT_RELA` y `DT_JMPREL`, con mapeo acotado a rangos `PT_LOAD`, validación del tamaño de entrada y resolución de nombres de símbolos dinámicos cuando están disponibles. Las relocaciones se muestran, no se aplican; límite total: 8.192 entradas.
- [x] Análisis de solo lectura de Mach-O32/64 en ambos órdenes de bytes: thin y fat/universal, slices de arquitectura, comandos de carga, segmentos, secciones, `LC_MAIN` y decodificación acotada de `LC_SYMTAB` / nlist32 / nlist64. Los rangos de datos de `LC_CODE_SIGNATURE` se comprueban frente a los límites del slice; es una validación estructural, no una verificación criptográfica de la firma. Se muestran hasta 8.192 símbolos y un prefijo de 16 MiB de la tabla de cadenas para el primer slice válido de un universal. También se comprueba que el nombre del segmento de cada sección coincida con el segmento contenedor y que sus rangos virtual y respaldado por archivo queden dentro de los del segmento. dyld export tries y chained fixups siguen sin implementarse.
- [x] Análisis estructural de Java .class y flujo de control JVM: valida el constant pool, muestra versión, clase, superclase, interfaces, campos, métodos, atributos y SourceFile; decodifica instrucciones, destinos de salto, bloques básicos e indicios de llamadas basados en el constant pool; también construye un grafo simbólico acotado dentro de la misma clase cuando coinciden exactamente propietario, nombre y descriptor, y genera una vista experimental de pseudocódigo similar a Java para patrones compatibles. No ejecuta bytecode y limita las listas mostradas. Las llamadas externas, heredadas y dinámicas permanecen sin resolver; la distribución virtual puede cambiar el destino.
- [x] Análisis acotado de CPython `.pyc` según PEP 552 (Python 3.7+): valida magic/flags y metadatos de caché por timestamp/tamaño o hash. Un lector marshal propio decodifica metadatos de objetos code para CPython 3.11–3.13; CPython 3.11 también ofrece una vista wordcode limitada con resolución de constantes/nombres y objetos code anidados; CPython 3.12/3.13 ahora muestran nombres de opcode específicos de cada versión y argumentos numéricos sin interpretar, sin afirmar que exista CFG/semántica de excepciones/pseudocódigo para esas versiones. El contenido nunca se entrega a un runtime Python ni al cargador marshal estándar y nunca se ejecuta. No es descompilación de código fuente ni verificación de bytecode. La vista CPython 3.11 también construye bloques básicos acotados y aristas de sucesores; decodifica `co_exceptiontable` con varints de 6 bits acotados, valida los rangos y destinos de los manejadores contra los límites de las instrucciones y añade aristas excepcionales al CFG marcadas como `EXC->offset`. Con una lista de instrucciones completa, la alcanzabilidad de los bloques se calcula desde el desplazamiento 0 siguiendo aristas normales y excepcionales conservadoras; si la lista está truncada, el estado permanece desconocido para evitar falsos positivos de código muerto. También registra pistas de nombre de baja confianza para llamadas y genera pseudocódigo experimental similar a Python para patrones compatibles. No es el código fuente original, puede no compilar y no sustituye un descompilador o verificador completo.
- [x] Comprobaciones estructurales ELF para segmentos o secciones W+X, solicitudes de pila ejecutable, rangos respaldados por archivo que exceden el archivo, tablas malformadas, tamaños incoherentes de segmentos LOAD y puntos de entrada fuera de segmentos LOAD ejecutables.
- [x] Extracción en flujo de cadenas ASCII y texto del rango ASCII codificado en UTF-16LE imprimibles de archivos PE/ELF/Mach-O, Java .class y Python .pyc. El motor Rust multihilo opcional dispone de una alternativa C#; ambos admiten progreso y cancelación cooperativa. Límite: 50 GiB por archivo (ventanas Rust de 8 MiB o búfer C# fijo de 128 KiB), hasta 2.000 resultados. Al alcanzar el límite de bytes o resultados, el análisis se marca como incompleto.
- [x] Perfil del contenido binario en flujo: entropía de Shannon (bits por byte), porcentaje de ASCII imprimible y porcentaje de bytes cero. Se incluye en los informes JSON/HTML; son indicadores de análisis, no pruebas de empaquetado ni de comportamiento malicioso.
- [x] Etapa y porcentaje del análisis en tiempo real en la barra de estado, progreso separado para el hash SHA-256 y la extracción de cadenas, y botón Cancelar. Rust comprueba la cancelación entre ventanas de lectura; C# entre lecturas del búfer.
- [x] Detección de cabecera CLR y descompilación a C# de ensamblados .NET administrados mediante ILSpy.
- [x] Revisión heurística para C#, Java, Kotlin, Python, JavaScript/TypeScript, Go, Rust, C/C++, PowerShell, PHP, Ruby, Swift, SQL y scripts shell. Los resultados incluyen ID de regla, gravedad, línea, evidencia, confianza y recomendación.
- [x] Seguimiento de datos hasta sumideros: C# usa árboles de Roslyn para asignaciones locales y uniones conservadoras de ramas/bucles, además de propagar argumentos posicionales contaminados a métodos auxiliares resueltos sin ambigüedad dentro del mismo archivo (profundidad máxima 8). Java, Kotlin, Python, JavaScript/TypeScript, PHP, Go y PowerShell usan un pase local limitado y orientado a líneas. La resolución entre archivos, los valores de retorno contaminados, la vinculación semántica y el modelado general de sanitizadores siguen pendientes.
- [x] Seguimiento local y acotado de flujo de datos para Java, Kotlin, Python, JavaScript/TypeScript, PHP, Go y PowerShell mediante un pase orientado a líneas. No proporciona análisis AST ni resolución entre archivos.
- [x] Listado de entradas ZIP/JAR/APK con avisos de path traversal y compresión inusualmente alta. Antes de crear `ZipArchive`, se prevalidan los recuentos EOCD/ZIP64 para no materializar directorios centrales de más de 10.000 entradas (también en archivos anidados). Los contenedores anidados se inspeccionan en memoria (profundidad 2, 32 contenedores, 4 MiB por archivo y 32 MiB en total) y las entradas Java `.class` se analizan (64 clases, 4 MiB por clase, 32 MiB totales, incluidos los JAR anidados). No se escriben archivos en disco ni se ejecuta su contenido. Los análisis JAR/ZIP también resuelven llamadas simbólicas entre clases cuando la clase y el método de destino son únicos en el mismo ámbito del archivo (hasta 16.384 sitios y 2.048 aristas); no se adivinan duplicados, herencia ni despacho dinámico.
- [x] Exportación de informes JSON y HTML independientes.
- [x] Interfaz en ruso, inglés, español, francés e italiano.

## Limitaciones y hoja de ruta

En un binario universal, las tablas detalladas de comandos de carga, segmentos, secciones y símbolos corresponden al primer slice válido. `LC_SYMTAB` valida los rangos de nlist32/nlist64; la vista se limita a 8.192 símbolos y 16 MiB de cadenas. `LC_UNIXTHREAD`, dyld export tries y chained fixups no se decodifican, y la firma del código no se verifica criptográficamente.

El analizador lee hasta 8 MiB y 250.000 líneas. Para C#, `CSharpAstFlowAnalyzer` sigue los flujos locales mediante árboles de Roslyn y `CSharpInterproceduralFlowAnalyzer` propaga argumentos posicionales contaminados y valores de retorno a través de métodos resueltos sin ambigüedad dentro del mismo archivo. Los límites son 512 declaraciones, profundidad de llamada 8, 2.048 expansiones interprocedimentales por archivo y profundidad 2 para explorar auxiliares sin argumentos contaminados. Omite sobrecargas ambiguas y argumentos con nombre; no resuelve otros archivos. Para Java, Kotlin, Python, JavaScript/TypeScript, PHP, Go y PowerShell, `SourceFlowAnalyzer` realiza un pase limitado orientado a líneas. No hay vinculación semántica general, seguimiento arbitrario de campos/punteros ni modelado general de sanitizadores. Los resultados requieren revisión manual y no demuestran explotabilidad.

El módulo nativo desensambla Windows PE x86/x64 desde el punto de entrada, las exportaciones y funciones internas x64 descubiertas mediante el directorio de excepciones (`.pdata` / `RUNTIME_FUNCTION`). Cada intervalo debe caber en el tamaño virtual declarado de la sección ejecutable y en sus bytes respaldados por el archivo; también se valida la cabecera `UNWIND_INFO` (versión, flags, prólogo y frame); el arreglo de códigos unwind y el trailer de handler/chain deben caber en el rango respaldado por el archivo. El análisis está limitado a 16.384 registros, 64 destinos y 0x800 bytes / 512 instrucciones por destino. Genera un CFG parcial y un grafo acotado de llamadas directas que solo vincula destinos que coinciden exactamente con el inicio de una función descubierta; las llamadas indirectas o sin coincidencia permanecen sin resolver. El pseudocódigo de tipo C es experimental, no código fuente original ni un descompilador completo, y aún no se decodifican los opcodes unwind. La inspección ELF también extrae dependencias de bibliotecas dinámicas y símbolos. Las direcciones solo se mapean a rangos de archivo de `PT_LOAD`; las cadenas y el número de símbolos están limitados, y `PT_DYNAMIC` sirve como alternativa cuando faltan secciones utilizables. ZIP/JAR/APK se inspeccionan mediante sus directorios centrales; los contenedores anidados compatibles se copian solo a búferes de memoria acotados. Las entradas Java `.class` se analizan con el parser de clases existente desde memoria, con límites de 64 clases, 4 MiB por clase y 32 MiB totales. No se escriben archivos en disco ni se ejecuta su contenido.

Trabajo previsto:

- [ ] Análisis completo de AST, flujo de control y datos, taint analysis entre procedimientos y grafos completos de llamadas.
- [ ] Reconstrucción completa del código fuente Python y recuperación completa de pseudocódigo nativo.

- [ ] Descompilación nativa completa con recuperación fiable de funciones, tipos, flujo de datos y estructuras de control; la vista actual es experimental y limitada.
- [ ] Laboratorio aislado en una VM desechable configurada por separado, con snapshots y validación del aislamiento.
- [ ] Recopilación opcional de telemetría de red y eventos del sistema dentro de la VM.
- [ ] Asistente de IA con explicaciones vinculadas a las evidencias del análisis.

Los archivos Java .class incluyen análisis estructural, instrucciones, bloques básicos, indicios de llamadas y una vista experimental de pseudocódigo Java y validación de tablas de excepciones contra los límites de las instrucciones, con aristas excepcionales en el CFG por método. La vista no es el código fuente original, puede no compilar y no sustituye un descompilador Java/Kotlin ni un verificador de bytecode. El CFG también marca los bloques no alcanzados desde el desplazamiento 0 a través de las aristas normales modeladas y las aristas de excepción conservadoras; es un análisis estático acotado, no una prueba de validez del verificador JVM. Python `.pyc` dispone de análisis acotado de objetos code para CPython 3.11–3.13 y vista wordcode/CFG para CPython 3.11; la reconstrucción completa del código fuente y la verificación profunda siguen pendientes; las tablas de nombres de opcode para 3.12/3.13 ya están implementadas; su CFG, semántica de excepciones, pseudocódigo y reconstrucción completa siguen pendientes.

## Tecnologías

- C# y .NET 10; WPF para la interfaz de Windows.
- Rust (cdylib) para extraer cadenas en paralelo y revisar la estructura de seguridad PE; C# ofrece alternativas administradas para ambos módulos.
- Umveil.Core para la lógica de análisis.
- ICSharpCode.Decompiler (ILSpy) para descompilación .NET.
- Iced para decodificar y formatear instrucciones x86/x64.
- Arquitectura modular para futuros analizadores y motores de descompilación.

## Compilar y ejecutar

En Windows, ejecuta `build.bat` desde la raíz del repositorio. Comprueba .NET 10 SDK, restaura los paquetes NuGet y compila la configuración Release. Si Rust stable (Cargo) está instalado, el script también compila el motor nativo; de lo contrario, Umveil usa la alternativa en C#.

También puedes usar PowerShell:

```powershell
dotnet restore .\Umveil.sln
dotnet build .\Umveil.sln -c Release
dotnet run --project .\src\Umveil.App\Umveil.App.csproj
```

## Principios de seguridad

1. La inspección normal es de solo lectura y no ejecuta el archivo analizado.
2. Los archivos se consideran entradas no confiables; los analizadores validan los límites antes de leer.
3. La descompilación está separada de la ejecución.
4. El análisis dinámico solo se añadirá mediante una VM aislada o un sandbox equivalente, configurado por separado.
5. Los resultados heurísticos incluyen evidencias y un nivel de confianza; no se presentan como veredictos definitivos.

Más información: [arquitectura](docs/ARCHITECTURE.md), [pruebas internas](tests/Umveil.SelfTest/Umveil.SelfTest.csproj) e [instrucciones de Copilot Review](docs/COPILOT_REVIEW.md).
