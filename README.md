# Safe Windows Hardening

A few minutes of setup that makes your Windows PC a lot harder to attack, especially on café, train and hotel Wi-Fi, **without breaking anything you use every day**.

- No downloads, no telemetry, no third-party tools: just built-in Windows commands.
- Every change is backed up first and can be undone with one command.
- You can preview everything before it touches your PC.

Works on Windows 10 and 11 (Home, Pro, Enterprise). Encrypted DNS needs Windows 11.

---

## Quick start

1. Download this repo: **Code → Download ZIP**, then unzip it.
2. Right-click **Start → Terminal (Admin)** or **Windows PowerShell (Admin)**.
3. Go to the folder and run:

```powershell
cd "$HOME\Downloads\safe-windows-hardening-main"   # the unzipped folder
Get-ChildItem *.ps1 | Unblock-File                  # tell Windows you trust these files you downloaded
Set-ExecutionPolicy -Scope Process Bypass           # allow scripts in THIS window only; closes with it
.\check.ps1                                         # see where you stand (changes nothing)
.\harden.ps1 -WhatIf                                # preview every change (changes nothing)
.\harden.ps1                                        # apply
```

4. Restart once. Run `.\check.ps1` again: everything should say **OK**.

Changed your mind? `.\undo.ps1` puts it all back.

### Save a report

Keep a before and after picture of your PC as a web page:

```powershell
.\check.ps1 -HtmlReport before.html
.\harden.ps1
.\check.ps1 -HtmlReport after.html
```

![Check-up report listing each item as OK or FIX, with how to fix it](docs/report.svg)

*Example with simulated results.* The report stays on your PC. It lists weak spots, so don't post it publicly. For scripts, `.\check.ps1 -Json` prints the same result as JSON.

> Read the scripts before you run them. That's good practice for any script from the internet, including this one. They're short and commented.

---

## What it does, and why

| Change | What it protects you from | What you lose |
|---|---|---|
| **Malware-blocking DNS** (Quad9 `9.9.9.9` + Cloudflare `1.1.1.2`) | Your PC refuses to look up known malware and phishing sites, even if you click a bad link. | Nothing. |
| **Encrypted DNS** (DNS over HTTPS) | People on the same Wi-Fi can't see or fake which sites you visit. | Nothing. Falls back to normal DNS on Wi-Fi with a login page. |
| **LLMNR off** | Windows stops asking the whole network "who is *printer*?". Attackers answer that and steal your password hash. | Nothing. Normal DNS does this job. |
| **NetBIOS off** | Same trick, older protocol. | Only very old (pre-2000s) file shares. |
| **Block incoming mDNS on public networks** | Strangers can't probe your PC by name on public Wi-Fi. | Nothing. Still works at home. |
| **Close Network Discovery over Teredo** | Removes a rarely used way for others to find your PC through an IPv6 tunnel. | Nothing. |
| **Apps accept connections only on Private networks** | Dev servers, games and other apps that once clicked "Allow" can't be reached by others on public Wi-Fi. | Nothing at home, if your home network is set to *Private*. |
| **Remote Assistance off** | Closes an old remote-control feature often abused in "tech support" scams. | Nothing. Quick Assist still works. |
| **AutoPlay / AutoRun off** | USB sticks and discs can't launch anything by themselves. | You open drives yourself in Explorer. |
| **Print Spooler refuses remote connections** | Blocks the attack path used by *PrintNightmare*. | Nothing. Printing and *Print to PDF* still work. |

Before changing anything, it creates a **System Restore point** as an extra safety net.

---

## Options

```powershell
.\harden.ps1 -SkipDns                # keep your current DNS (for example if you use Pi-hole or NextDNS)
.\harden.ps1 -RequireEncryptedDns    # never fall back to plain DNS (stricter; may break Wi-Fi login pages)
.\harden.ps1 -SkipAppFirewallRules   # don't touch app firewall rules
```

---

## Good to know

- **Using a VPN or Cloudflare WARP?** They manage DNS themselves, so the script leaves those adapters alone. To get malware blocking there, turn on the VPN's own filter. For WARP: `warp-cli dns families malware`.
- **Set your home network to Private.** Go to Settings → Network & internet → Wi-Fi (or Ethernet) → your network → *Private network*. Public Wi-Fi stays *Public*.
- **Keep `backup.json`.** It's created next to the scripts and is what `undo.ps1` uses. It only holds your old settings and contains no passwords.
- Running `harden.ps1` again is safe. It keeps your original backup.

---

## More quick wins (do these by hand)

- **Turn on two-step sign-in or a passkey** for your Microsoft account.
- **Save your drive recovery key**: check account.microsoft.com/devices/recoverykey.
- **Keep Memory integrity on**: Windows Security → Device security → Core isolation.
- **Use one antivirus.** Microsoft Defender is enough for most people. Skip "PC cleaner" or "repair" tools.
- **Developers:** run local servers on `127.0.0.1`, not `0.0.0.0`.
- **Update** Windows, your browser and your apps.

---

## Files

| File | What it does |
|---|---|
| `check.ps1` | Read-only check-up. Shows OK / FIX for each item, with how to fix it. `-HtmlReport file.html` saves a report, `-Json` is for scripts. |
| `harden.ps1` | Applies the changes above. Supports `-WhatIf` preview. |
| `undo.ps1` | Restores everything from `backup.json`. |

## License

MIT. Use it, share it, improve it. No warranty: preview first, and keep your backup.
