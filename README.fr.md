# Umveil

🌐 [Русский](README.md) · [English](README.en.md) · **Français** · [Italiano](README.it.md)

**Umveil** est un laboratoire d'analyse logicielle pour Windows.

L'objectif est de réunir dans une seule application l'inspection sécurisée des fichiers, l'identification des formats, la décompilation, l'analyse statique de sécurité et l'analyse dynamique contrôlée.

> **Important :** Umveil n'exécute pas les fichiers lors de l'analyse initiale. Les programmes inconnus ou potentiellement dangereux ne seront lancés que dans un environnement isolé, via un futur module d'analyse dynamique.

## État actuel

Fondations initiales du projet :

- [x] Application WPF développée en C# / .NET 10.
- [x] Sélection de fichiers et glisser-déposer.
- [x] Identification de plusieurs formats courants à partir de leurs signatures.
- [x] Empreinte SHA-256, taille, chemin et date de modification.
- [x] Analyse initiale des en-têtes Windows PE.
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

## Technologies

- C# et .NET 10.
- WPF pour l'interface de bureau Windows.
- Bibliothèque Umveil.Core pour la logique d'analyse.
- ICSharpCode.Decompiler (ILSpy) pour la décompilation .NET.
- Architecture modulaire avec des interfaces pour les futurs moteurs d'analyse et de décompilation.

## Exécution locale

Le SDK .NET 10 et Windows avec prise en charge de WPF sont nécessaires. Depuis la racine du dépôt, exécutez dotnet restore .\Umveil.sln, dotnet build .\Umveil.sln -c Release, puis dotnet run --project .\src\Umveil.App\Umveil.App.csproj.

## Remarques sur la décompilation

La première version prend en charge les assemblys .NET gérés (généralement des fichiers EXE et DLL contenant un en-tête CLR). Le C# décompilé est une reconstruction du code IL, et non une copie garantie du projet source d'origine. La taille des fichiers d'entrée est limitée à 128 Mio.

## Principes de sécurité

1. L'inspection initiale est en lecture seule et n'exécute jamais le fichier analysé.
2. Les analyseurs traitent le contenu des fichiers comme des données non fiables et vérifient les limites avant toute lecture.
3. La décompilation est distincte de l'exécution du programme.
4. L'analyse dynamique sera ajoutée uniquement au moyen d'une machine virtuelle isolée ou d'un bac à sable équivalent.
5. Les résultats du scanner incluront des éléments de preuve et un niveau de confiance. Une correspondance heuristique ne sera pas présentée comme une vulnérabilité confirmée.

Voir la présentation de l'architecture dans docs/ARCHITECTURE.md.
