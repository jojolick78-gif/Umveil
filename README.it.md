# Umveil

🌐 [Русский](README.md) · [English](README.en.md) · [Français](README.fr.md) · **Italiano**

**Umveil** è un laboratorio desktop per l'analisi del software su Windows.

L'obiettivo è riunire in un'unica applicazione l'ispezione sicura dei file, il riconoscimento dei formati, la decompilazione, l'analisi statica della sicurezza e l'analisi dinamica controllata.

> **Importante:** durante l'ispezione iniziale Umveil non esegue i file analizzati. I programmi sconosciuti o potenzialmente pericolosi verranno eseguiti soltanto in un ambiente isolato tramite un futuro modulo di analisi dinamica.

## Stato attuale

Fondamenta iniziali del progetto:

- [x] Applicazione WPF sviluppata in C# / .NET 10.
- [x] Selezione dei file e trascinamento nella finestra.
- [x] Riconoscimento di diversi formati comuni tramite firme.
- [x] Hash SHA-256, dimensione, percorso e data di modifica.
- [x] Analisi iniziale delle intestazioni Windows PE.
- [x] Rilevamento di architettura, sottosistema, punto di ingresso e sezioni PE.
- [x] Rilevamento dell'intestazione CLR come indicatore di un assembly .NET.
- [ ] Integrazione dei decompilatori.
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

## Tecnologie

- C# e .NET 10.
- WPF per l'interfaccia desktop Windows.
- Una libreria Umveil.Core separata per la logica di analisi.
- Architettura modulare con interfacce per i futuri motori di analisi e decompilazione.

## Esecuzione locale

Sono necessari .NET 10 SDK e Windows con supporto WPF.

Dalla cartella principale del repository:

```powershell
dotnet restore .\Umveil.sln
dotnet build .\Umveil.sln -c Release
dotnet run --project .\src\Umveil.App\Umveil.App.csproj
```

## Principi di sicurezza

1. L'ispezione iniziale è in sola lettura e non esegue mai il file analizzato.
2. I parser considerano i contenuti dei file come dati non attendibili e verificano i limiti prima di leggere.
3. La decompilazione è separata dall'esecuzione del programma.
4. L'analisi dinamica sarà aggiunta soltanto tramite una macchina virtuale isolata o una sandbox equivalente.
5. I risultati dello scanner includeranno prove e un livello di affidabilità. Una corrispondenza euristica non verrà presentata come una vulnerabilità confermata.

Consulta la [panoramica dell'architettura](docs/ARCHITECTURE.md).
