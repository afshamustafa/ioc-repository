# IOC Formatter & GitHub Committer

A Python command-line tool that classifies Indicators of Compromise (IOCs), formats them into a structured CSV, and commits the output directly to a GitHub repository.

---

## Quick Start

```cmd
pip install requests python-dotenv
python ioc_formatter.py
```

See [SOP.md](SOP.md) for full setup instructions.

---

## Project Structure

```
ioc-formatter/
├── ioc_formatter.py   # Main script
├── .env.example       # Environment variable template
├── .gitignore         # Prevents secrets from being committed
├── requirements.txt   # Python dependencies
├── README.md          # This file
└── SOP.md             # Full standard operating procedure
```

---

## Supported IOC Types

| Type | Format | Example |
|---|---|---|
| `ip` | IPv4 address | `77.90.42.187` |
| `domain` | Hostname / domain | `evil.example.com` |
| `url` | HTTP/HTTPS URL | `https://malicious.site/path` |
| `hash_md5` | 32 hex chars | `a7704fbccaeb78678a5f94714993567c` |
| `hash_sha1` | 40 hex chars | `1cf04c05d9f9de72fcb7727ca405699ed7b77948` |
| `hash_sha256` | 64 hex chars | `e75f3bdbda3ba9366f6120671081e3973f4d86...` |

---

## License

Internal use only — Security Team.
