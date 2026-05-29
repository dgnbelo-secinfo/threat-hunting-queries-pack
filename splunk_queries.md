# Splunk Threat Hunting Queries

## Failed Logon Attempts

```spl
index=* EventCode=4625
| stats count by Account_Name, src_ip
| sort - count
```

## PowerShell Execution

```spl
index=* EventCode=4104
| stats count by Computer, User
```

## Suspicious Process Creation

```spl
index=* EventCode=4688
| search Process_Name="*powershell.exe"
```

## Multiple Authentication Failures

```spl
index=* EventCode=4625
| bucket span=5m _time
| stats count by _time, src_ip
| where count > 10
```

## Service Installation Detection

```spl
index=* EventCode=7045
```
