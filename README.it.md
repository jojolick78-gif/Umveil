# Umveil

🌐 [Русский](README.md) · [English](README.en.md) · [Español](README.es.md) · [Français](README.fr.md) · **Italiano**

**Umveil** è un laboratorio desktop per l'analisi del software su Windows.

L'obiettivo è riunire in un'unica applicazione l'ispezione sicura dei file, il riconoscimento dei formati, la decompilazione, l'analisi statica della sicurezza e l'analisi dinamica controllata.

> **Importante:** durante l'ispezione iniziale Umveil non esegue i file analizzati. I programmi sconosciuti o potenzialmente pericolosi verranno eseguiti soltanto in un ambiente isolato tramite un futuro modulo di analisi dinamica.

## Stato attuale

Fondamenta iniziali del progetto:

- [x] Applicazione WPF sviluppata in C# / .NET 10.
- [x] Interfaccia personalizzabile: temi Windows 7 Aero, scuro e classico, quattro colori principali, scala e larghezza della navigazione.
- [x] Salvataggio locale della lingua e dell'aspetto in `%LOCALAPPDATA%/Umveil/settings.json`.
- [x] Selezione dei file e trascinamento nella finestra.
- [x] Riconoscimento di diversi formati comuni tramite firme.
- [x] Hash SHA-256, dimensione, percorso e data di modifica.
- [x] Analisi iniziale delle intestazioni Windows PE.
- [x] Ispezione ELF32/ELF64 in sola lettura: endianess, ABI, architettura, tipo di file, punto di ingresso, sezioni e segmenti.
- [x] Segnali strutturali ELF per memoria W+X, stack eseguibile e intervalli oltre la fine del file.
- [x] Rilevamento di architettura, sottosistema, punto di ingresso e sezioni PE.
- [x] Rilevamento dell'intestazione CLR come indicatore di un assembly .NET.
- [x] Decompilazione degli assembly .NET gestiti in C# tramite il motore ILSpy.
- [ ] Decompilatori per Java, bytecode Python e binari nativi.
- [ ] Analisi del codice sorgente e rilevamento delle vulnerabilità.
- [ ] Grafo delle chiamate e visualizzazione della struttura del programma.
- [ ] Laboratorio isolato per l'analisi dinamica.
- [ ] Monitoraggio delle attività di rete e di sistema.
- [ ] Assistente IA e report.

## Lingue previste per l'applicazione

- Russo
- Spagnolo
- Inglese americano (English — United States)
- Francese
- Italiano

## Architettura multilingue

L'applicazione desktop e il nucleo condiviso sono attualmente sviluppati in C#/.NET. Tuttavia, Umveil non è limitato a C#: singoli analizzatori e decompilatori possono essere sviluppati in C++, Rust, Python, Java, Go e altri linguaggi, quindi collegati tramite adattatori per strumenti esterni e scambio strutturato dei dati.

Il linguaggio usato per sviluppare un modulo Umveil è distinto dai linguaggi dei programmi analizzati. Il supporto per ogni formato verrà aggiunto tramite un motore dedicato e sarà indicato come disponibile soltanto dopo essere stato testato.

Le prossime aree includono bytecode Java/Kotlin, bytecode Python e binari nativi C/C++/Rust/Go.

## Tecnologie

- C# e .NET 10.
- WPF per l'interfaccia desktop Windows.
- Libreria Umveil.Core per la logica di analisi.
- ICSharpCode.Decompiler (ILSpy) per la decompilazione .NET.
- Architettura modulare con interfacce per i futuri motori di analisi e decompilazione.

## Esecuzione locale

Su Windows, il modo più semplice per compilare è fare doppio clic su build.bat nella cartella principale del repository. Lo script verifica la presenza del SDK .NET 10, ripristina i pacchetti NuGet e compila la configurazione Release.

Puoi anche eseguire manualmente i comandi in PowerShell:

```powershell
dotnet restore .\Umveil.sln
dotnet build .\Umveil.sln -c Release
dotnet run --project .\src\Umveil.App\Umveil.App.csproj
```

## Note sulla decompilazione

La prima versione supporta gli assembly .NET gestiti (in genere file EXE e DLL con intestazione CLR). Il C# decompilato è una ricostruzione del codice IL, non una copia garantita del progetto sorgente originale. La dimensione dei file in ingresso è limitata a 128 MiB.

## Principi di sicurezza

1. L'ispezione iniziale è in sola lettura e non esegue mai il file analizzato.
2. I parser considerano i contenuti dei file come dati non attendibili e verificano i limiti prima di leggere.
3. La decompilazione è separata dall'esecuzione del programma.
4. L'analisi dinamica sarà aggiunta soltanto tramite una macchina virtuale isolata o una sandbox equivalente.
5. I risultati dello scanner includeranno prove e un livello di affidabilità. Una corrispondenza euristica non verrà presentata come una vulnerabilità confermata.

Consulta la panoramica dell'architettura in docs/ARCHITECTURE.md.
