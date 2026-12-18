
## Avanzamento della fase 4 — rilevamento semantico dei processi in C#

L’analisi del flusso C# riconosce System.Diagnostics.Process.Start come sink di avvio di un processo solo quando Roslyn risolve la chiamata al tipo .NET e il valore non attendibile è associato al primo parametro stringa, fileName. I tipi definiti dall’utente con lo stesso nome vengono esclusi. Questa prima parte non modella ancora i campi o le proprietà di ProcessStartInfo, i valori passati solo tramite il parametro separato arguments né tutte le API di avvio dei processi. Le altre euristiche di esecuzione dei comandi restano limitate e non costituiscono un modello semantico completo delle API.


Il binding del sink C# controlla anche l’identità dell’assembly: Roslyn deve risolvere l’implementazione effettiva del runtime nell’assembly System.Diagnostics.Process. Viene quindi escluso anche un tipo definito nel codice analizzato che usurpa il nome completo System.Diagnostics.Process.
