
## Progreso de la fase 4: detección semántica de procesos en C#

El analizador de flujo de C# reconoce System.Diagnostics.Process.Start como destino de inicio de procesos solo cuando Roslyn resuelve la llamada al tipo de .NET y el valor no confiable está vinculado al primer parámetro de tipo cadena, fileName. Se excluyen los tipos definidos por el usuario que tengan el mismo nombre. Esta primera parte todavía no modela los campos o propiedades de ProcessStartInfo, los valores enviados únicamente mediante el parámetro independiente arguments ni todas las API posibles para iniciar procesos. Las demás heurísticas de ejecución de comandos siguen siendo limitadas y no representan un modelo semántico completo de las API.
