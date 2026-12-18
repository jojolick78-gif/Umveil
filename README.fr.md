
## Avancement de la phase 4 — détection sémantique des processus en C#

L’analyse du flux C# reconnaît System.Diagnostics.Process.Start comme un point de lancement de processus uniquement lorsque Roslyn résout l’appel vers le type .NET et que la valeur non fiable est liée au premier paramètre chaîne, fileName. Les types définis par l’utilisateur portant le même nom sont exclus. Cette première étape ne modélise pas encore les champs ou propriétés de ProcessStartInfo, les valeurs transmises uniquement par le paramètre distinct arguments, ni toutes les API de lancement de processus. Les autres heuristiques d’exécution de commandes restent limitées et ne constituent pas un modèle sémantique complet des API.


La liaison du sink C# vérifie également l’identité de l’assembly : Roslyn doit résoudre l’implémentation réelle du runtime dans l’assembly System.Diagnostics.Process. Un type défini dans le code analysé qui usurpe le nom complet System.Diagnostics.Process est donc également exclu.
