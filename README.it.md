# Umveil

🌐 [Русский](README.md) · [English](README.en.md) · [Español](README.es.md) · [Français](README.fr.md) · **Italiano**

**Umveil** è un laboratorio desktop per l'analisi statica del software su Windows.

Riunisce l'ispezione sicura dei file, il riconoscimento dei formati, l'analisi PE/ELF, la decompilazione .NET, la revisione euristica del codice sorgente e la generazione di report. Durante la normale ispezione i file analizzati non vengono eseguiti.

> **Importante:** Umveil non include ancora un ambiente isolato per l'analisi dinamica. Non eseguire campioni sconosciuti sul sistema principale.

## Funzionalità implementate

- [x] Applicazione desktop WPF con C# / .NET 10.
- [x] Temi Windows 7 Aero, scuro e classico; quattro colori di accento; scala dell'area di lavoro e larghezza della barra laterale.
- [x] Salvataggio automatico della lingua e delle preferenze grafiche in `%LOCALAPPDATA%/Umveil/settings.json`.
- [x] Selezione e trascinamento dei file; riconoscimento dei formati comuni tramite firme.
- [x] Hash SHA-256 e metadati di base dei file.
- [x] Analisi Windows PE: architettura, sottosistema, punto di ingresso e sezioni.
- [x] Analisi degli import/export PE: DLL, funzioni importate, import per ordinal, export ed export inoltrati.
- [x] Indicatori euristici delle API basati sugli import PE, con spiegazioni e avvisi per la revisione manuale.
- [x] Controlli PE: sezioni RWX, flag ASLR/DEP/CFG, posizione del punto di ingresso, intervalli di sezione non validi o sovrapposti, metadati dei certificati e indicatori di dati overlay.
- [x] Disassemblaggio nativo limitato x86/x64 dei file Windows PE per il punto di ingresso e le funzioni esportate, con indizi sui riferimenti alle chiamate. Non è un grafo completo del flusso di controllo.
- [x] Analisi ELF32/ELF64 in sola lettura: ordine dei byte, ABI, architettura, tipo di file, punto di ingresso, sezioni e intestazioni dei programmi.
- [x] Controlli ELF per sezioni/segmenti W+X, richieste di stack eseguibile e intervalli oltre la fine del file.
- [x] Estrazione limitata di stringhe ASCII incorporate nei file PE/ELF tramite un modulo nativo Rust multithread, con fallback C# se la DLL non è disponibile (limite di 64 MiB e 2.000 risultati) Limite: 50 GiB per file (lettura in streaming in blocchi da 8 MiB con Rust; C# usa un buffer da 128 KiB), fino a 2.000 risultati. I file oltre 50 GiB vengono analizzati parzialmente e contrassegnati come troncati.
- [x] Rilevamento dell'intestazione CLR e decompilazione in C# degli assembly .NET gestiti tramite ILSpy.
- [x] Revisione euristica del codice sorgente per C#, Java, Kotlin, Python, JavaScript/TypeScript, Go, Rust, C/C++, PowerShell, PHP, Ruby, Swift, SQL e script shell. I risultati includono ID della regola, gravità, riga, estratto di prova, livello di affidabilità e raccomandazione.
- [x] Elenco delle voci ZIP/JAR/APK senza estrazione, con avvisi per path traversal e rapporti di compressione insoliti.
- [x] Esportazione di report JSON e HTML autonomi.
- [x] Interfaccia in russo, inglese, spagnolo, francese e italiano.

## Limiti e roadmap

L'analizzatore del codice sorgente non costruisce AST completi, non esegue taint analysis interprocedurale e non dimostra che un problema sia sfruttabile. Una corrispondenza con una regola è un'indicazione da verificare manualmente, non una vulnerabilità confermata.

Il modulo nativo attualmente disassembla istruzioni x86/x64 dei file Windows PE; non ricostruisce il codice sorgente C/C++ né pseudocodice simile a C. L'ispezione ELF copre per ora intestazioni, sezioni e segmenti, ma non dipendenze dinamiche o tabella dei simboli dinamici. L'ispezione ZIP/JAR/APK legge solo i metadati e non estrae il contenuto.

Lavori pianificati:

- [ ] Analisi completa degli AST, flusso di controllo e dei dati, taint analysis interprocedurale e grafi completi delle chiamate.
- [ ] Decompilatori per bytecode Java/Kotlin e bytecode Python.
- [ ] Dipendenze dinamiche e simboli dinamici ELF.
- [ ] Decompilazione nativa in pseudocodice simile a C.
- [ ] Laboratorio isolato su una VM usa-e-getta configurata separatamente, con snapshot e verifica dell'isolamento.
- [ ] Raccolta facoltativa di telemetria di rete ed eventi di sistema all'interno della VM.
- [ ] Assistente IA che fonda le spiegazioni sulle prove dell'analisi.

## Tecnologie

- C# e .NET 10; WPF per l'interfaccia Windows.
- Rust (cdylib) per l'estrazione parallela limitata di stringhe; C# resta l'alternativa.
- Umveil.Core per la logica di analisi.
- ICSharpCode.Decompiler (ILSpy) per la decompilazione .NET.
- Iced per la decodifica e la formattazione delle istruzioni native x86/x64.
- Architettura modulare per futuri analizzatori e motori di decompilazione.

## Compilazione ed esecuzione

Su Windows, esegui `build.bat` dalla cartella principale del repository. Lo script verifica la presenza di .NET 10 SDK, ripristina i pacchetti NuGet e compila la configurazione Release. Se Rust stable (Cargo) è installato, lo script compila anche il motore nativo; altrimenti Umveil usa il fallback C#.

In alternativa, esegui questi comandi in PowerShell:

```powershell
dotnet restore .\Umveil.sln
dotnet build .\Umveil.sln -c Release
dotnet run --project .\src\Umveil.App\Umveil.App.csproj
```

## Principi di sicurezza

1. La normale ispezione è in sola lettura e non esegue il file analizzato.
2. Il contenuto dei file è considerato input non attendibile; i parser verificano i limiti prima di leggere.
3. La decompilazione è separata dall'esecuzione del programma.
4. L'analisi dinamica verrà introdotta solo tramite una VM isolata e configurata separatamente o una sandbox equivalente.
5. I risultati euristici includono prove e un livello di affidabilità; non vengono presentati come verdetti definitivi.

Altre informazioni: [architettura del progetto](docs/ARCHITECTURE.md), [self-test](tests/Umveil.SelfTest/Umveil.SelfTest.csproj) e [istruzioni Copilot Review](docs/COPILOT_REVIEW.md).
