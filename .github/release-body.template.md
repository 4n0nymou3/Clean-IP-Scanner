## Clean IP Scanner v{{PROJECT_VERSION}}

**Clean IP Scanner for Termux (Android ARM64)**

### Installation (Direct Download)

```
pkg update && pkg upgrade -y && pkg install -y wget unzip && wget https://github.com/{{GITHUB_REPOSITORY}}/releases/latest/download/clean-ip-scanner-arm64.zip && unzip clean-ip-scanner-arm64.zip && chmod +x clean-ip-scanner
```

Then run:

```
./clean-ip-scanner
```

### Installation (Build from Source with Xray)

```
curl -sL https://raw.githubusercontent.com/{{GITHUB_REPOSITORY}}/main/install.sh | bash
```

### Usage

```
clean-ip-scanner
```

Then choose: 1 for normal scan, 2 for Xray scan.

Then choose the goal: 1 for speed, 2 for game.

Press Ctrl+C to stop and see results.

### What's New in v{{PROJECT_VERSION}}

{{RELEASE_NOTES}}

### Xray Mode Configuration

Choose **Xray scan** and paste your config when asked:
- **URL format** → saved to `config/xray_config.txt`
- **JSON format** → saved to `config/xray_config.json`

Manual editing of these files is still supported.

---
Made with love for Iranian users