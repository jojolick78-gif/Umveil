# Umveil

🌐 [English](README.md) · [Русский](README.ru.md) · [Español](README.es.md) · **Français** · [Italiano](README.it.md)

[Matrice de prise en charge des formats et langages](docs/SUPPORT_MATRIX.md)

**Umveil** est un environnement de bureau Windows pour l'analyse statique des logiciels. Il analyse structurellement les fichiers PE, ELF et Mach-O, y compris les binaires thin et fat/universels, et extrait en flux les chaînes ASCII et texte de la plage ASCII encodé en UTF-16LE jusqu'à 50 Gio par fichier et calcule l'entropie de Shannon et la distribution des octets. Il affiche la progression, permet l'annulation coopérative et n'exécute pas les fichiers analysés.

Il réunit l'inspection sûre des fichiers, l'identification des formats, l'analyse PE/ELF, la décompilation .NET, l'examen heuristique du code source et la génération de rapports. Les fichiers analysés ne sont pas exécutés lors d'une inspection normale.

> **Important :** Umveil ne comprend pas encore d'environnement isolé pour l'analyse dynamique. N'exécutez pas d'échantillons inconnus sur votre système principal.

## Fonctionnalités implémentées

- [x] Application WPF en C# / .NET 10.
- [x] Thèmes Windows 7 Aero, sombre et classique ; quatre couleurs d'accentuation ; échelle de l'espace de travail et largeur de la barre latérale.
- [x] Enregistrement automatique de la langue et de l'apparence dans `%LOCALAPPDATA%/Umveil/settings.json`.
- [x] Sélection de fichiers et glisser-déposer ; identification des formats courants par signature.
- [x] Empreinte SHA-256 et métadonnées de base des fichiers.
- [x] Analyse Windows PE : architecture, sous-système, point d'entrée et sections.
- [x] Analyse des imports/exports PE : DLL, fonctions importées, imports par ordinal, exports et exports transférés.
- [x] Indicateurs heuristiques d'API fondés sur les imports PE, avec explications et demande de vérification manuelle.
- [x] Vérifications PE : sections RWX, indicateurs ASLR/DEP/CFG, emplacement du point d'entrée, plages de sections invalides ou chevauchantes, métadonnées de certificat, données overlay et limites de `SizeOfHeaders`. Le contrôle structurel s'exécute en Rust lorsque la DLL native est disponible et dispose d'un repli C#.
- [x] Désassemblage natif limité x86/x64 des fichiers Windows PE pour le point d'entrée et les fonctions exportées. Les appels directs/indirects sont séparés des cibles de branchement conditionnelles/inconditionnelles, et un CFG partiel borné affiche les blocs de base et les successeurs observés dans chaque plage décodée. Pour les plages x64 `RUNTIME_FUNCTION` entièrement décodées, sans branche indirecte, cible directe externe ni gestionnaire unwind non modélisé, l'accessibilité est calculée depuis l'entrée de la fonction ; les chemins non résolus et plages incomplètes restent `Unknown`. Un aperçu expérimental de pseudocode de type C traduit un sous-ensemble limité de déplacements, opérations arithmétiques, comparaisons, appels, branchements et retours, en conservant les registres et indicateurs explicites ; les instructions non prises en charge restent des commentaires d'assemblage. Le balayage linéaire peut inclure des octets inatteignables ou des données ; il ne reconstruit pas le code source d'origine et ne constitue pas un décompilateur complet. Un aperçu linéaire borné du point d'entrée est également disponible pour ELF32/ELF64 little-endian x86/x64 (si l'entrée correspond à des octets de fichier d'un `PT_LOAD` exécutable) et Mach-O thin x86/x64 (si `LC_MAIN` correspond à un segment exécutable). Chaque aperçu est limité à 4 Kio / 512 instructions, affiche les références d'appels/branches observées et revérifie le SHA-256. Un CFG limité de blocs de base est également généré à partir des branches directes et des arêtes de continuation observées dans la fenêtre décodée ; les cibles indirectes restent non résolues. Ce n'est ni un CFG complet de fonction ni un décompilateur. Mach-O universel, ELF big-endian et autres architectures restent limités à l'inspection structurelle. L'aperçu ELF inclut aussi jusqu'à 16 fonctions `STT_FUNC` nommées et de taille définie issues des tables dynamique `SHT_DYNSYM` et statique `SHT_SYMTAB`, à condition que chaque fonction soit entièrement contenue dans une plage `PT_LOAD` exécutable adossée au fichier ; les fonctions supprimées par stripping ou dépourvues de nom ne sont pas découvertes. L'aperçu Mach-O thin inclut aussi jusqu'à 16 symboles `N_SECT` nommés dans les sections `__text` ; comme nlist ne stocke pas la taille des fonctions, chaque aperçu est limité par l'adresse du symbole suivant ou par la fin de la section, sans garantir la véritable limite d'une fonction.
- [x] Analyse ELF32/ELF64 en lecture seule : ordre des octets, ABI, architecture, type de fichier, point d'entrée, sections et en-têtes de programme. Les nombres étendus de sections et d'en-têtes de programme, ainsi que l'index de la table des noms de sections, sont résolus via l'en-tête de section zéro. La taille complète déclarée des tables est vérifiée ; l'analyse est limitée à 4 096 sections et 1 024 en-têtes de programme. La table des noms de sections peut être lue même si son en-tête se trouve au-delà de la limite des sections affichées.
- [x] Métadonnées dynamiques ELF : dépendances via `DT_NEEDED` et analyse bornée des symboles via `SHT_DYNSYM` validée ou `PT_DYNAMIC` / `DT_SYMTAB` ; le nombre de symboles est déterminé par `DT_HASH` ou un parcours limité de `DT_GNU_HASH`.
- [x] Inspection des relocations ELF dynamiques via `PT_DYNAMIC` (`DT_REL`, `DT_RELA`, `DT_JMPREL`), avec mappage borné dans les segments `PT_LOAD`, validation des tailles d'entrée et résolution des noms de symboles dynamiques lorsque disponibles. Les relocations sont affichées, jamais appliquées ; limite globale de 8 192 entrées.
- [x] Inspection bornée des relocalisations ELF `REL` / `RELA` depuis les sections : validation des tailles et plages, résolution des tables `SYMTAB` / `DYNSYM` liées et de la section cible, affichage de l'offset, du type pour i386/x86-64/ARM/AArch64/RISC-V et du nom de symbole. Les addends signés `RELA` sont conservés ; affichage limité à 8 192 entrées.
- [x] Analyse en lecture seule de Mach-O32/64 dans les deux ordres d'octets : fichiers thin et fat/universels, tranches d'architecture, commandes de chargement, segments, sections, `LC_MAIN` et décodage borné de `LC_SYMTAB` / nlist32 / nlist64. Les plages de données `LC_CODE_SIGNATURE` sont vérifiées par rapport aux limites de la tranche ; il s'agit d'une validation structurelle, et non d'une vérification cryptographique de signature. Jusqu'à 8 192 symboles et un préfixe de 16 Mo de la table de chaînes sont affichés pour la première tranche valide d'un universel. Les enregistrements de section sont également vérifiés par rapport au nom du segment parent et à ses plages virtuelles et adossées au fichier. Les dyld export tries et chained fixups ne sont pas implémentés.
- [x] Analyse structurelle Java .class et du flux de contrôle JVM : validation du constant pool, version, classe, superclasse, interfaces, champs, méthodes, attributs et SourceFile ; décodage borné des instructions, cibles de branchement, blocs de base et indices d'appels fondés sur le constant pool ; un graphe symbolique borné est aussi construit dans la même classe lorsque propriétaire, nom et descripteur correspondent exactement, avec aperçu expérimental de pseudocode de type Java pour les motifs pris en charge. Aucun bytecode n'est exécuté. Les appels externes, hérités et dynamiques restent non résolus ; la répartition virtuelle peut modifier la cible.
- [x] Analyse bornée de CPython `.pyc` selon PEP 552 (Python 3.7+) : validation du magic/des flags et des métadonnées de cache par horodatage/taille ou hash. Un lecteur marshal dédié décode les métadonnées des objets code pour CPython 3.11–3.13 ; CPython 3.11 bénéficie aussi d'une vue wordcode bornée avec résolution des constantes/noms et des objets code imbriqués. Le contenu n'est jamais transmis à un runtime Python ni au lecteur marshal standard et n'est jamais exécuté. Ce n'est ni une décompilation source ni une vérification du bytecode. La vue CPython 3.11 construit également des blocs de base bornés et des arêtes de successeurs ; elle décode `co_exceptiontable` avec des varints bornés de 6 bits, valide les plages et cibles des gestionnaires par rapport aux limites des instructions et ajoute des arêtes exceptionnelles au CFG marquées `EXC->offset`. Lorsque la liste des instructions est complète, l'accessibilité des blocs est calculée depuis l'offset 0 en suivant les arêtes normales et exceptionnelles conservatrices ; si la liste est tronquée, l'état reste inconnu afin d'éviter de signaler à tort du code mort. Elle fournit aussi des indices de nom à faible confiance pour les appels, et génère un pseudocode expérimental de type Python pour les motifs pris en charge. Il ne s'agit pas du code source d'origine, il peut ne pas compiler et ne remplace pas un décompilateur ou vérificateur complet.
- [x] Vérifications structurelles ELF des segments ou sections W+X, demandes de pile exécutable, plages adossées au fichier qui le dépassent, tables mal formées, incohérences de taille des segments LOAD et points d'entrée hors des segments LOAD exécutables.
- [x] Extraction en flux de chaînes ASCII et texte de la plage ASCII encodé en UTF-16LE imprimables depuis les fichiers PE/ELF/Mach-O, Java .class et Python .pyc. Le moteur Rust multithread facultatif dispose d'un repli C# ; les deux prennent en charge la progression et l'annulation coopérative. Limite : 50 Gio par fichier (fenêtres Rust de 8 Mio ou tampon C# fixe de 128 Kio), jusqu'à 2 000 résultats. Lorsque la limite d'octets ou de résultats est atteinte, l'analyse est signalée comme incomplète.
- [x] Profil binaire en flux : entropie de Shannon (bits par octet), proportion d'ASCII imprimable et proportion d'octets nuls. Le profil figure dans les rapports JSON/HTML ; ces mesures sont des indices de tri, pas une preuve de compression ou de comportement malveillant.
- [x] Étape et pourcentage de l'analyse en temps réel dans la barre d'état, progression distincte pour le hachage SHA-256 et l'extraction des chaînes, et bouton Annuler. Rust vérifie l'annulation entre les fenêtres de lecture ; le repli C# entre les lectures du tampon.
- [x] Détection de l'en-tête CLR et décompilation en C# des assemblys .NET gérés avec ILSpy.
- [x] Analyse heuristique du code source pour C#, Java, Kotlin, Python, JavaScript/TypeScript, Go, Rust, C/C++, PowerShell, PHP, Ruby, Swift, SQL et scripts shell. Les résultats indiquent l'identifiant de règle, la gravité, la ligne, un extrait de preuve, le niveau de confiance et une recommandation.
- [x] Suivi des flux vers les points sensibles : C# utilise les arbres Roslyn pour les affectations locales et les jonctions conservatrices des branches/boucles, et propage aussi les arguments positionnels contaminés vers des méthodes auxiliaires résolues sans ambiguïté dans le même fichier (profondeur maximale 8). Java, Kotlin, Python, JavaScript/TypeScript, PHP, Go et PowerShell utilisent un passage local borné orienté ligne. La résolution inter-fichiers, les valeurs de retour contaminées, la liaison sémantique et la modélisation générale des assainisseurs restent absentes.
- [x] Suivi local et borné des flux de données pour Java, Kotlin, Python, JavaScript/TypeScript, PHP, Go et PowerShell au moyen d'un passage orienté ligne. Il ne fournit ni analyse AST ni résolution inter-fichiers.
- [x] Liste des entrées ZIP/JAR/APK avec avertissements sur le path traversal et les taux de compression inhabituels. Les comptes EOCD/ZIP64 sont prévalidés avant la création de `ZipArchive`, afin de ne pas matérialiser les répertoires centraux de plus de 10 000 entrées (archives imbriquées comprises). Les archives imbriquées sont inspectées en mémoire (profondeur 2, 32 conteneurs, 4 Mio par archive et 32 Mio au total) et les entrées Java `.class` sont analysées (64 classes, 4 Mio par classe, 32 Mio au total, y compris les JAR imbriqués). Aucun fichier n'est écrit sur disque ni exécuté.
- [x] Export de rapports JSON et HTML autonomes.
- [x] Interface en russe, anglais, espagnol, français et italien.

## Limites et feuille de route

Dans un binaire universel, les tableaux détaillés des commandes, segments, sections et symboles concernent la première tranche valide. `LC_SYMTAB` valide les plages nlist32/nlist64 ; l'affichage est limité à 8 192 symboles et 16 Mo de chaînes. `LC_UNIXTHREAD`, les dyld export tries et les chained fixups ne sont pas décodés ; la signature du code n'est pas vérifiée cryptographiquement.

L'analyseur lit jusqu'à 8 Mio et 250 000 lignes. Pour C#, `CSharpAstFlowAnalyzer` suit les flux locaux via les arbres Roslyn et `CSharpInterproceduralFlowAnalyzer` propage les arguments positionnels contaminés vers des méthodes résolues sans ambiguïté dans le même fichier (jusqu'à 512 déclarations et une profondeur de 8). Les surcharges ambiguës et les arguments nommés sont ignorés ; les valeurs de retour et les autres fichiers ne sont pas propagés. Pour Java, Kotlin, Python, JavaScript/TypeScript, PHP, Go et PowerShell, `SourceFlowAnalyzer` effectue un passage local borné orienté ligne. Il n'y a pas de liaison sémantique générale, de suivi arbitraire des champs/pointeurs ni de modèle général des assainisseurs. Les résultats exigent une vérification manuelle et ne prouvent pas l'exploitabilité.

Le module natif désassemble les PE Windows x86/x64 à partir du point d'entrée, des exports et des fonctions internes x64 trouvées via le répertoire d'exceptions (`.pdata` / `RUNTIME_FUNCTION`). Chaque plage doit tenir dans la taille virtuelle déclarée de la section exécutable et dans ses octets présents dans le fichier ; l'en-tête `UNWIND_INFO` est validé (version, indicateurs, prologue et frame) ; le tableau des codes unwind et le trailer handler/chain doivent tenir dans la plage présente dans le fichier. L'analyse est limitée à 16 384 enregistrements, 64 cibles et 0x800 octets / 512 instructions par cible. Un CFG partiel et un graphe borné des appels directs sont générés ; seules les destinations correspondant exactement au début d'une fonction découverte sont reliées. Les appels indirects ou sans correspondance restent non résolus. Le pseudocode C reste expérimental ; les opcodes unwind ne sont pas encore décodés et il ne s'agit pas d'un décompilateur complet. L'inspection ELF extrait également les dépendances de bibliothèques dynamiques et les symboles. Les adresses ne sont associées qu'à des plages de fichier `PT_LOAD` ; les chaînes et le nombre de symboles sont limités, et `PT_DYNAMIC` sert de repli lorsque les sections ne sont pas exploitables. L'inspection ZIP/JAR/APK lit les répertoires centraux ; les archives imbriquées compatibles sont copiées uniquement dans des tampons mémoire bornés. Les entrées Java `.class` sont analysées par le parseur de classes existant depuis la mémoire, avec une limite de 64 classes, 4 Mio par classe et 32 Mio au total. Aucun fichier n'est écrit sur disque ni exécuté.

Travaux prévus :

- [ ] Analyse complète des AST, des flux de contrôle et de données, taint analysis interprocédurale et graphes d'appels complets.
- [ ] Reconstruction complète du code source Python et récupération complète du pseudocode natif.

- [ ] Décompilation native complète avec récupération fiable des fonctions, types, flux de données et structures de contrôle ; l'aperçu actuel reste expérimental et limité.
- [ ] Laboratoire isolé sur une VM jetable provisionnée séparément, avec instantanés et validation de l'isolation.
- [ ] Collecte facultative de télémétrie réseau et d'événements système dans la VM.
- [ ] Assistant IA dont les explications s'appuient sur les preuves de l'analyse.

Les fichiers Java .class disposent d'une analyse structurelle, d'instructions, de blocs de base, d'indices d'appels et d'un aperçu expérimental de pseudocode Java et une validation des tables d'exceptions par rapport aux limites des instructions, avec des arêtes exceptionnelles dans le CFG par méthode. Cet aperçu n'est pas le code source d'origine, peut ne pas compiler et ne remplace ni un décompilateur Java/Kotlin ni un vérificateur de bytecode. Le CFG marque aussi les blocs non atteints depuis l'offset 0 via les arêtes normales modélisées et les arêtes d'exception conservatrices ; il s'agit d'une analyse statique bornée, pas d'une preuve de validité par un vérificateur JVM. Les fichiers Python `.pyc` disposent d'une analyse bornée des objets code pour CPython 3.11–3.13 et d'une vue wordcode/CFG pour CPython 3.11 ; la reconstruction complète du code source et la vérification approfondie restent à faire ; les tables d'opcodes de CPython 3.12/3.13 restent également à ajouter.

## Technologies

- C# et .NET 10 ; WPF pour l'interface Windows.
- Rust (cdylib) pour l'extraction parallèle de chaînes et l'examen structurel de sécurité PE ; C# fournit un repli géré pour les deux modules.
- Umveil.Core pour la logique d'analyse.
- ICSharpCode.Decompiler (ILSpy) pour la décompilation .NET.
- Iced pour le décodage et le formatage des instructions natives x86/x64.
- Architecture modulaire pour les futurs analyseurs et moteurs de décompilation.

## Compilation et lancement

Sous Windows, lancez `build.bat` depuis la racine du dépôt. Le script vérifie la présence du SDK .NET 10, restaure les packages NuGet et compile la configuration Release. Si Rust stable (Cargo) est installé, le script compile également le moteur natif ; sinon, Umveil utilise sa solution de repli en C#.

Vous pouvez également exécuter ces commandes dans PowerShell :

```powershell
dotnet restore .\Umveil.sln
dotnet build .\Umveil.sln -c Release
dotnet run --project .\src\Umveil.App\Umveil.App.csproj
```

## Principes de sécurité

1. Une inspection normale est en lecture seule et n'exécute pas le fichier analysé.
2. Le contenu des fichiers est considéré comme une entrée non fiable ; les analyseurs vérifient les limites avant toute lecture.
3. La décompilation est distincte de l'exécution du programme.
4. L'analyse dynamique ne sera ajoutée qu'au moyen d'une VM isolée configurée séparément ou d'un bac à sable équivalent.
5. Les résultats heuristiques comportent des preuves et un niveau de confiance ; ils ne sont pas présentés comme des verdicts définitifs.

Pour en savoir plus : [architecture du projet](docs/ARCHITECTURE.md), [auto-tests](tests/Umveil.SelfTest/Umveil.SelfTest.csproj) et [instructions Copilot Review](docs/COPILOT_REVIEW.md).
