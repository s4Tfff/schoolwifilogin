Set fso = CreateObject("Scripting.FileSystemObject")
Set ws = CreateObject("Wscript.Shell")
scriptDir = fso.GetParentFolderName(WScript.ScriptFullName)
scriptPath = scriptDir & "\app.py"
On Error Resume Next
ws.Run "pythonw.exe """ & scriptPath & """", 0, False
If Err.Number <> 0 Then
    Err.Clear
    ws.Run "python.exe """ & scriptPath & """", 1, False
End If
