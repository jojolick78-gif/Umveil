# Umveil

🌐 [Русский](README.md) · [English](README.en.md) · **Español** · [Français](README.fr.md) · [Italiano](README.it.md)

**Umveil** es un entorno de escritorio para inspección estática de archivos y programas en Windows.

## Funciones implementadas

- Aplicación WPF para .NET 10.
- Temas personalizables: Windows 7 Aero, oscuro y clásico; cuatro colores de énfasis, escala y ancho de navegación.
- Guardado local de idioma y apariencia en `%LOCALAPPDATA%/Umveil/settings.json`.
- Selección de archivos y arrastrar y soltar.
- Identificación de formatos comunes por firmas.
- Cálculo de SHA-256 y metadatos del archivo.
- Análisis de cabeceras PE, arquitectura, secciones, importaciones y exportaciones.
- Inspección de solo lectura ELF32/ELF64: endianess, ABI, arquitectura, tipo de archivo, punto de entrada, secciones y segmentos.
- Señales estructurales ELF para memoria W+X, pila ejecutable y rangos fuera del archivo.
- Indicadores heurísticos de API de Windows.
- Desensamblado nativo x86/x64 mediante Iced.
- Descompilación de ensamblados .NET administrados a C# mediante ILSpy.
- Revisión heurística de código fuente para C#, Java, Kotlin, Python, JavaScript/TypeScript, Go, Rust, C/C++, PowerShell, PHP, Ruby, Swift, SQL y scripts de shell.
- Listado de entradas ZIP/JAR/APK sin extraer archivos.
- Detección de rutas peligrosas y relaciones de compresión inusuales en archivos ZIP.
- Exportación local de informes JSON y HTML.
- Interfaz en inglés, ruso, español, francés e italiano.

## Limitaciones importantes

El análisis de código fuente es heurístico. No realiza análisis completo de AST, flujo de datos entre funciones ni demuestra que una vulnerabilidad sea explotable. La inspección de archivos ZIP solo lee metadatos; no extrae ni ejecuta el contenido.

El desensamblador nativo muestra instrucciones x86/x64, pero no reconstruye código fuente C/C++. Los descompiladores Java/Kotlin y Python todavía no están integrados.

La ejecución dinámica requiere una máquina virtual desechable, instantáneas y aislamiento de red. Umveil no ejecuta muestras desconocidas en el sistema Windows anfitrión y todavía no incluye ese laboratorio.

## Compilar

Instala .NET 10 SDK y ejecuta `build.bat` desde la carpeta del proyecto.

También puedes usar PowerShell:

```powershell
dotnet restore .\Umveil.sln
dotnet build .\Umveil.sln -c Release
```

## Seguridad

- El análisis estático lee el archivo, no lo ejecuta.
- Los resultados heurísticos son señales para revisión manual, no veredictos.
- Los archivos de archivo se inspeccionan sin extracción automática.
- La ejecución de muestras desconocidas debe realizarse únicamente en una VM aislada, configurada por separado.
