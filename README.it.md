# Umveil

🌐 [English](README.md) · [Русский](README.ru.md) · [Español](README.es.md) · [Français](README.fr.md) · **Italiano**

[Tabella di supporto per formati e linguaggi](docs/SUPPORT_MATRIX.md)

**Umveil** è un ambiente desktop Windows per l'analisi statica del software. Analizza strutturalmente i file PE, ELF e Mach-O, inclusi i binari thin e fat/universal, ed estrae in streaming stringhe ASCII e testo dell'intervallo ASCII codificato in UTF-16LE fino a 50 GiB per file e calcola l'entropia di Shannon e la distribuzione dei byte. Mostra l'avanzamento, supporta l'annullamento cooperativo e non esegue i file analizzati.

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
- [x] Controlli PE: sezioni RWX, flag ASLR/DEP/CFG, posizione del punto di ingresso, intervalli di sezione non validi o sovrapposti, metadati dei certificati, dati overlay e limiti di `SizeOfHeaders`. La revisione strutturale viene eseguita in Rust quando è disponibile la DLL nativa e dispone di un fallback C#.
- [x] Disassemblaggio nativo limitato x86/x64 dei file Windows PE per il punto di ingresso e le funzioni esportate. Le chiamate dirette/indirette sono separate dai salti condizionali/incondizionati e un CFG parziale limitato mostra blocchi di base e successori osservati in ogni intervallo decodificato. Per gli intervalli x64 `RUNTIME_FUNCTION` completamente decodificati, senza salti indiretti, destinazioni dirette esterne o gestori unwind non modellati, la raggiungibilità viene calcolata dall'ingresso della funzione; i percorsi irrisolti e gli intervalli incompleti restano `Unknown`. Un'anteprima sperimentale di pseudocodice simile a C traduce un sottoinsieme limitato di spostamenti, operazioni aritmetiche, confronti, chiamate, salti e ritorni, mantenendo espliciti registri e flag; le istruzioni non supportate restano commenti con l'assembly. La scansione lineare può includere byte irraggiungibili o dati; non ricostruisce il sorgente originale e non è un decompilatore completo. È inoltre disponibile un'anteprima lineare limitata del punto di ingresso per ELF32/ELF64 little-endian x86/x64 (quando l'entry point è mappato in byte di file di un `PT_LOAD` eseguibile) e Mach-O thin x86/x64 (quando `LC_MAIN` è mappato in un segmento eseguibile). Ogni anteprima è limitata a 4 KiB / 512 istruzioni, elenca i riferimenti osservati a chiamate/salti e verifica nuovamente SHA-256. Viene inoltre generato un CFG limitato di blocchi di base dai salti diretti e dagli archi di continuazione osservati nella finestra decodificata; i target indiretti restano irrisolti. Non è un CFG completo delle funzioni né un decompilatore. Mach-O universal, ELF big-endian e altre architetture restano limitati all'ispezione strutturale. L'anteprima ELF include anche fino a 16 funzioni `STT_FUNC` con nome e dimensione definita provenienti dalle tabelle dinamica `SHT_DYNSYM` e statica `SHT_SYMTAB`, purché ogni funzione sia interamente contenuta in un intervallo `PT_LOAD` eseguibile supportato dal file; le funzioni eliminate dallo stripping o prive di nome non vengono individuate. L'anteprima Mach-O thin include anche fino a 16 simboli `N_SECT` con nome nelle sezioni `__text`; poiché nlist non memorizza le dimensioni delle funzioni, ogni anteprima è limitata dall'indirizzo del simbolo successivo o dalla fine della sezione, senza confermare il confine effettivo di una funzione.
- [x] Analisi ELF32/ELF64 in sola lettura: ordine dei byte, ABI, architettura, tipo di file, punto di ingresso, sezioni e intestazioni dei programmi. I conteggi estesi di sezioni e intestazioni dei programmi, insieme all'indice della tabella dei nomi delle sezioni, vengono risolti tramite l'intestazione della sezione zero. Viene verificata la dimensione completa dichiarata delle tabelle; l'analisi è limitata a 4.096 sezioni e 1.024 intestazioni dei programmi. La tabella dei nomi delle sezioni può essere letta anche quando la sua intestazione si trova oltre il limite delle sezioni visualizzate.
- [x] Metadati dinamici ELF: dipendenze tramite `DT_NEEDED` e analisi limitata dei simboli tramite `SHT_DYNSYM` convalidata o `PT_DYNAMIC` / `DT_SYMTAB`; il numero di simboli viene ricavato da `DT_HASH` o da una scansione limitata di `DT_GNU_HASH`.
- [x] Ispezione delle rilocazioni ELF dinamiche tramite `PT_DYNAMIC` (`DT_REL`, `DT_RELA`, `DT_JMPREL`), con mappatura limitata nelle aree `PT_LOAD`, convalida delle dimensioni delle voci e risoluzione dei nomi dei simboli dinamici quando disponibili. Le rilocazioni vengono mostrate, non applicate; limite complessivo di 8.192 voci.
- [x] Ispezione limitata delle rilocazioni ELF `REL` / `RELA` basate sulle sezioni: convalida dimensioni e intervalli, risolve le tabelle `SYMTAB` / `DYNSYM` collegate e la sezione di destinazione, e mostra offset, tipo per i386/x86-64/ARM/AArch64/RISC-V e nome del simbolo. Conserva gli addend `RELA` con segno; visualizzazione limitata a 8.192 voci.
- [x] Analisi in sola lettura di Mach-O32/64 in entrambi gli ordini dei byte: file thin e fat/universal, slice architetturali, load command, segmenti, sezioni, `LC_MAIN` e decodifica limitata di `LC_SYMTAB` / nlist32 / nlist64. Gli intervalli dei dati `LC_CODE_SIGNATURE` vengono verificati rispetto ai limiti dello slice; si tratta di una convalida strutturale, non di una verifica crittografica della firma. Per il primo slice valido di un universal vengono mostrati fino a 8.192 simboli e un prefisso di 16 MiB della string table. I record delle sezioni vengono inoltre confrontati con il nome del segmento contenitore e con i relativi intervalli virtuali e basati su file. dyld export trie e chained fixups non sono implementati.
- [x] Controlli strutturali ELF per segmenti o sezioni W+X, richieste di stack eseguibile, intervalli basati su dati del file che superano la fine del file, tabelle malformate, dimensioni incoerenti dei segmenti LOAD e punti di ingresso esterni ai segmenti LOAD eseguibili.
- [x] Estrazione in streaming di stringhe ASCII e testo dell'intervallo ASCII codificato in UTF-16LE stampabili dai file PE/ELF/Mach-O, Java .class e Python .pyc. Il motore Rust multithread opzionale dispone di un fallback C#; entrambi supportano l'avanzamento e l'annullamento cooperativo. Limite: 50 GiB per file (finestre Rust da 8 MiB o buffer C# fisso da 128 KiB), fino a 2.000 risultati. Al raggiungimento del limite di byte o risultati, la scansione viene indicata come incompleta.
- [x] Analisi limitata di CPython `.pyc` secondo PEP 552 (Python 3.7+): convalida magic/flag e metadati della cache basati su timestamp/dimensione o hash. Un lettore marshal dedicato decodifica i metadati degli oggetti code per CPython 3.11–3.13; CPython 3.11 offre anche una vista wordcode limitata con risoluzione di costanti/nomi e oggetti code annidati. Il contenuto non viene mai passato a un runtime Python o al lettore marshal standard e non viene mai eseguito. Non è una decompilazione del sorgente né una verifica del bytecode. La vista CPython 3.11 costruisce anche blocchi di base e archi successori limitati; decodifica `co_exceptiontable` con varint a 6 bit limitati, convalida gli intervalli e i target dei gestori rispetto ai confini delle istruzioni e aggiunge archi eccezionali al CFG contrassegnati `EXC->offset`. Con un elenco completo delle istruzioni, la raggiungibilità dei blocchi viene calcolata dall'offset 0 seguendo gli archi normali e quelli eccezionali conservativi; se l'elenco è troncato, lo stato rimane sconosciuto per evitare falsi positivi sul codice morto. Registra inoltre suggerimenti di nome a bassa affidabilità per le chiamate e genera pseudocodice sperimentale simile a Python per i pattern supportati. Non è il sorgente originale, potrebbe non compilare e non sostituisce un decompilatore o verificatore completo.
- [x] Profilo del contenuto binario in streaming: entropia di Shannon (bit per byte), percentuale di ASCII stampabile e percentuale di byte zero. Il profilo è incluso nei report JSON/HTML; sono indicatori di triage, non prove di compressione o comportamento dannoso.
- [x] Fase e percentuale dell'analisi in tempo reale nella barra di stato, avanzamento separato per hash SHA-256 ed estrazione delle stringhe, e pulsante Annulla. Rust controlla l'annullamento tra le finestre di lettura; il fallback C# tra le letture del buffer.
- [x] Analisi strutturale dei file Java .class e del flusso di controllo JVM: convalida del constant pool, versione, classe, superclasse, interfacce, campi, metodi, attributi e SourceFile; decodifica limitata delle istruzioni, destinazioni dei salti, blocchi di base e suggerimenti di chiamata basati sul constant pool; crea inoltre un grafo simbolico limitato all'interno della stessa classe quando proprietario, nome e descrittore corrispondono esattamente, con un'anteprima sperimentale di pseudocodice Java per i pattern supportati. Il bytecode non viene eseguito. Le chiamate esterne, ereditate e dinamiche restano irrisolte; il dispatch virtuale può modificare la destinazione.
- [x] Rilevamento dell'intestazione CLR e decompilazione in C# degli assembly .NET gestiti tramite ILSpy.
- [x] Revisione euristica del codice sorgente per C#, Java, Kotlin, Python, JavaScript/TypeScript, Go, Rust, C/C++, PowerShell, PHP, Ruby, Swift, SQL e script shell. I risultati includono ID della regola, gravità, riga, estratto di prova, livello di affidabilità e raccomandazione.
- [x] Tracciamento dei flussi verso sink pericolosi: C# usa gli alberi Roslyn per assegnazioni locali e join conservativi di rami/cicli, e propaga anche argomenti contaminati posizionali verso metodi ausiliari risolti senza ambiguità nello stesso file (profondità massima 8). Java, Kotlin, Python, JavaScript/TypeScript, PHP, Go e PowerShell usano un passaggio locale limitato orientato alle righe. La risoluzione tra file, i valori restituiti contaminati, il binding semantico e la modellazione generale dei sanitizer restano non implementati.
- [x] Tracciamento locale e limitato del flusso dei dati per Java, Kotlin, Python, JavaScript/TypeScript, PHP, Go e PowerShell mediante un passaggio orientato alle righe. Non fornisce analisi AST né risoluzione tra file.
- [x] Elenco delle voci ZIP/JAR/APK con avvisi per path traversal e rapporti di compressione insoliti. I conteggi EOCD/ZIP64 vengono prevalidati prima di creare `ZipArchive`, così i cataloghi centrali con oltre 10.000 voci non vengono materializzati (anche negli archivi annidati). Gli archivi annidati sono ispezionati in memoria (profondità 2, 32 contenitori, 4 MiB per archivio e 32 MiB totali) e le voci Java `.class` vengono analizzate (64 classi, 4 MiB per classe, 32 MiB totali, inclusi i JAR annidati). Nessun file viene scritto su disco o eseguito. Le scansioni JAR/ZIP risolvono anche le chiamate simboliche tra classi quando la classe e il metodo di destinazione sono univoci nello stesso ambito dell'archivio (fino a 16.384 siti e 2.048 archi); duplicati, ereditarietà e dispatch dinamico non vengono indovinati.
- [x] Esportazione di report JSON e HTML autonomi.
- [x] Interfaccia in russo, inglese, spagnolo, francese e italiano.

## Limiti e roadmap

In un binario universal, le tabelle dettagliate di load command, segmenti, sezioni e simboli si riferiscono al primo slice valido. `LC_SYMTAB` convalida gli intervalli nlist32/nlist64; la visualizzazione è limitata a 8.192 simboli e 16 MiB di stringhe. `LC_UNIXTHREAD`, dyld export trie e chained fixups non vengono decodificati e la firma del codice non viene verificata crittograficamente.

L'analizzatore legge fino a 8 MiB e 250.000 righe. Per C#, `CSharpAstFlowAnalyzer` segue i flussi locali tramite gli alberi Roslyn e `CSharpInterproceduralFlowAnalyzer` propaga argomenti posizionali contaminati e valori restituiti attraverso metodi risolti senza ambiguità nello stesso file. I limiti sono 512 dichiarazioni, profondità di chiamata 8, 2.048 espansioni interprocedurali per file e profondità 2 per esplorare helper senza argomenti contaminati. Gli overload ambigui e gli argomenti nominati vengono ignorati; gli altri file non vengono risolti. Per Java, Kotlin, Python, JavaScript/TypeScript, PHP, Go e PowerShell, `SourceFlowAnalyzer` esegue un passaggio locale limitato orientato alle righe. Non sono presenti binding semantico generale, tracciamento arbitrario di campi/puntatori o modellazione generale dei sanitizer. I risultati richiedono revisione manuale e non dimostrano l'exploitability.

Il modulo nativo disassembla PE Windows x86/x64 dal punto di ingresso, dalle esportazioni e dalle funzioni interne x64 individuate tramite l'exception directory (`.pdata` / `RUNTIME_FUNCTION`). Ogni intervallo deve rientrare nella dimensione virtuale dichiarata della sezione eseguibile e nei byte presenti nel file; viene convalidato anche l'header `UNWIND_INFO` (versione, flag, prologo e frame); l'array dei codici unwind e il trailer handler/chain devono rientrare nell'intervallo presente nel file. L'analisi è limitata a 16.384 record, 64 destinazioni e 0x800 byte / 512 istruzioni per destinazione. Vengono generati un CFG parziale e un grafo limitato delle chiamate dirette; vengono collegati solo i target che corrispondono esattamente all'inizio di una funzione individuata. Le chiamate indirette o senza corrispondenza restano irrisolte. Il pseudocodice C è sperimentale; gli opcode unwind non sono ancora decodificati e non si tratta di un decompilatore completo. L'ispezione ELF estrae anche le dipendenze delle librerie dinamiche e i simboli. Gli indirizzi vengono associati solo a intervalli di file `PT_LOAD`; stringhe e numero di simboli sono limitati e `PT_DYNAMIC` viene usato quando le sezioni non sono utilizzabili. L'ispezione ZIP/JAR/APK legge le directory centrali; gli archivi annidati supportati vengono copiati solo in buffer di memoria limitati. Le voci Java `.class` vengono analizzate dal parser di classi esistente in memoria, con limiti di 64 classi, 4 MiB per classe e 32 MiB totali. Nessun file viene scritto su disco o eseguito.

Lavori pianificati:

- [ ] Analisi completa degli AST, flusso di controllo e dei dati, taint analysis interprocedurale e grafi completi delle chiamate.
- [ ] Ricostruzione completa del codice sorgente Python e recupero completo del pseudocodice nativo.

- [ ] Decompilazione nativa completa con recupero affidabile di funzioni, tipi, flusso dei dati e strutture di controllo; l'anteprima attuale è sperimentale e limitata.
- [ ] Laboratorio isolato su una VM usa-e-getta configurata separatamente, con snapshot e verifica dell'isolamento.
- [ ] Raccolta facoltativa di telemetria di rete ed eventi di sistema all'interno della VM.
- [ ] Assistente IA che fonda le spiegazioni sulle prove dell'analisi.

I file Java .class includono analisi strutturale, istruzioni, blocchi di base, suggerimenti di chiamata e un'anteprima sperimentale di pseudocodice Java e la convalida delle tabelle delle eccezioni rispetto ai confini delle istruzioni, con archi eccezionali nel CFG per metodo. L'anteprima non è il sorgente originale, potrebbe non compilare e non sostituisce un decompilatore Java/Kotlin o un verificatore del bytecode. Il CFG contrassegna anche i blocchi non raggiunti dall'offset 0 tramite gli archi normali modellati e quelli eccezionali conservativi; è un'analisi statica limitata, non una prova di validità del verificatore JVM. I file Python `.pyc` supportano l'analisi limitata degli oggetti code per CPython 3.11–3.13 e una vista wordcode/CFG per CPython 3.11; la ricostruzione completa del codice sorgente e la verifica approfondita restano da implementare; anche le tabelle degli opcode di CPython 3.12/3.13 devono ancora essere aggiunte.

## Tecnologie

- C# e .NET 10; WPF per l'interfaccia Windows.
- Rust (cdylib) per l'estrazione parallela di stringhe e la revisione strutturale della sicurezza PE; C# fornisce fallback gestiti per entrambi i moduli.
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
