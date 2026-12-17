# Umveil

🌐 [Русский](README.md) · [English](README.en.md) · [Español](README.es.md) · **Français** · [Italiano](README.it.md)

**Umveil** est un laboratoire d'analyse logicielle pour Windows.

L'objectif est de réunir dans une seule application l'inspection sécurisée des fichiers, l'identification des formats, la décompilation, l'analyse statique de sécurité et l'analyse dynamique contrôlée.

> **Important :** Umveil n'exécute pas les fichiers lors de l'analyse initiale. Les programmes inconnus ou potentiellement dangereux ne seront lancés que dans un environnement isolé, via un futur module d'analyse dynamique.

## État actuel

Fondations initiales du projet :

- [x] Application WPF développée en C# / .NET 10.
- [x] Apparence personnalisable : thèmes Windows 7 Aero, sombre et classique, quatre couleurs d'accentuation, échelle et largeur de navigation.
- [x] Enregistrement local de la langue et de l'apparence dans `%LOCALAPPDATA%/Umveil/settings.json`.
- [x] Sélection de fichiers et glisser-déposer.
- [x] Identification de plusieurs formats courants à partir de leurs signatures.
- [x] Empreinte SHA-256, taille, chemin et date de modification.
- [x] Analyse initiale des en-têtes Windows PE.
- [x] Inspection ELF32/ELF64 en lecture seule : ordre des octets, ABI, architecture, type, point d'entrée, sections et segments.
- [x] Signaux structurels ELF pour les segments W+X, la pile exécutable et les plages hors fichier.
- [x] Détection de l'architecture, du sous-système, du point d'entrée et des sections PE.
- [x] Détection de l'en-tête CLR comme indice d'un assembly .NET.
- [x] Décompilation des assemblys .NET gérés en C# avec le moteur ILSpy.
- [ ] Décompilateurs pour Java, le bytecode Python et les binaires natifs.
- [ ] Analyse du code source et détection de vulnérabilités.
- [ ] Graphe d'appels et visualisation de la structure du programme.
- [ ] Environnement isolé d'analyse dynamique.
- [ ] Surveillance des activités réseau et système.
- [ ] Assistant IA et rapports.

## Langues prévues pour l'application

- Russe
- Espagnol
- Anglais américain (English — United States)
- Français
- Italien

## Architecture multilingue

L'application de bureau et le noyau commun sont actuellement développés en C#/.NET. Umveil n'est toutefois pas limité au C# : des analyseurs et décompilateurs distincts peuvent être développés en C++, Rust, Python, Java, Go ou dans d'autres langages, puis connectés via des adaptateurs d'outils externes et un échange de données structuré.

Le langage utilisé pour développer un module Umveil est indépendant des langages des programmes analysés. La prise en charge de chaque format cible sera ajoutée avec un moteur dédié et ne sera déclarée disponible qu'après avoir été testée.

Les prochaines pistes incluent le bytecode Java/Kotlin, le bytecode Python et les binaires natifs C/C++/Rust/Go.

## Technologies

- C# et .NET 10.
- WPF pour l'interface de bureau Windows.
- Bibliothèque Umveil.Core pour la logique d'analyse.
- ICSharpCode.Decompiler (ILSpy) pour la décompilation .NET.
- Architecture modulaire avec des interfaces pour les futurs moteurs d'analyse et de décompilation.

## Exécution locale

Sous Windows, la méthode la plus simple consiste à double-cliquer sur build.bat à la racine du dépôt. Le script vérifie la présence du SDK .NET 10, restaure les packages NuGet et compile la configuration Release.

Les commandes peuvent également être exécutées manuellement dans PowerShell :

```powershell
dotnet restore .\Umveil.sln
dotnet build .\Umveil.sln -c Release
dotnet run --project .\src\Umveil.App\Umveil.App.csproj
```

## Remarques sur la décompilation

La première version prend en charge les assemblys .NET gérés (généralement des fichiers EXE et DLL contenant un en-tête CLR). Le C# décompilé est une reconstruction du code IL, et non une copie garantie du projet source d'origine. La taille des fichiers d'entrée est limitée à 128 Mio.

## Principes de sécurité

1. L'inspection initiale est en lecture seule et n'exécute jamais le fichier analysé.
2. Les analyseurs traitent le contenu des fichiers comme des données non fiables et vérifient les limites avant toute lecture.
3. La décompilation est distincte de l'exécution du programme.
4. L'analyse dynamique sera ajoutée uniquement au moyen d'une machine virtuelle isolée ou d'un bac à sable équivalent.
5. Les résultats du scanner incluront des éléments de preuve et un niveau de confiance. Une correspondance heuristique ne sera pas présentée comme une vulnérabilité confirmée.

Voir la présentation de l'architecture dans docs/ARCHITECTURE.md.
