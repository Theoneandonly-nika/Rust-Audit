# Optional Windows scheduling

Build a release executable and complete a manual smoke run first. Keep the
project at a stable path and customize `config/smoke.json` from the example.

```powershell
cargo build --release --locked
.\target\release\isip-browser-audit.exe --config .\config\smoke.json
.\windows\register-task.ps1
```

The task runs hourly, uses the current interactive user without administrator
privileges, and has a fifteen-minute time limit. It skips overlapping scheduled
instances. Reports and launcher logs go under
`%LOCALAPPDATA%\ISIP-Browser-Audit\reports`. The laptop must be awake and the user
logged on. Reports accumulate; review and manage retention yourself.

The runner also takes a lock scoped to its output directory. Use the same output
location for manual and scheduled runs if they must not overlap. Scripts do not
send reports or messages. Do not schedule repeated full crawls by default.

If scripts are blocked, use the execution policy approved for your environment;
do not disable policy machine-wide.

Remove the task:

```powershell
Unregister-ScheduledTask -TaskName 'ISIP Browser Smoke Audit' -Confirm:$false
```

The scheduling scripts require real-machine Windows verification before use.
