# VNIT Smart Gate (practice version, use dummy data only)

## Run on a Mac
1. Unzip the folder.
2. Open Terminal, type `cd ` (with a space), drag the folder in, press Return.
3. Run `python3 server.py`. If macOS offers to install developer tools, accept, then run it again.
4. First run asks for an admin password (typing stays invisible).
5. Open http://localhost:8000. Sign in as `admin`, then create guards under Admin.

Data is saved in `data/`. Back it up; do not share it.

## Before real use
- Not online yet. It only accepts connections from this computer. Three gates need one hosted server with HTTPS.
- Not built: admin corrections, editing/disabling guards, gate-wise and purpose-wise charts, monthly reports, printed passes, vehicle photos, date/purpose filters, separate drivers and vehicles screens.
- Sessions reset when the server restarts. No encryption at rest, backups or data-deletion schedule.
- VNIT must approve collection of photos and ID details (India's DPDP rules).
