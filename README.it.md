
## Avanzamento della fase 4 — rilevamento semantico dei processi in C#

L’analisi del flusso C# riconosce System.Diagnostics.Process.Start come sink di avvio di un processo solo quando Roslyn risolve la chiamata al tipo .NET e il valore non attendibile è associato al primo parametro stringa, fileName. I tipi definiti dall’utente con lo stesso nome vengono esclusi. Questa prima parte non modella ancora i campi o le proprietà di ProcessStartInfo, i valori passati solo tramite il parametro separato arguments né tutte le API di avvio dei processi. Le altre euristiche di esecuzione dei comandi restano limitate e non costituiscono un modello semantico completo delle API.
