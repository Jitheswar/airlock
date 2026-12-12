# Airlock

Airlock is a coding agent for your terminal. Ask it to explain a project, edit files, or run tests.

## Install

**Linux and macOS**

```sh
curl --proto '=https' --tlsv1.2 -fsSLO https://raw.githubusercontent.com/Jitheswar/airlock/main/install.sh && sh install.sh
```

Already downloaded the script? Run `sh install.sh` to open the install and uninstall menu.

**Windows PowerShell**

```powershell
Invoke-WebRequest https://raw.githubusercontent.com/Jitheswar/airlock/main/install.ps1 -OutFile install.ps1
.\install.ps1
```

## Get started

Run these commands in your project directory.

```sh
airlock login
airlock
```

Choose a subscription or an API key. Subscription sign-in uses [Codex](https://developers.openai.com/codex/auth/) for ChatGPT, [Claude Code](https://code.claude.com/docs/en/quickstart) for Claude, or [Antigravity](https://antigravity.google/docs/cli/) for Gemini.

For a single task, try `airlock "Review my changes for bugs"`.

## In a session

| Command | What it does |
| --- | --- |
| `/login` | Change provider or sign-in method |
| `/models` | Pick a model from your current provider |
| `/tier` | Choose a starting effort for the task |
| `/effort` | Pin a specific reasoning level |
| `/access` | Switch between host and full access |
| `Ctrl+C` | Stop the current task, or quit when idle |

Hit a usage limit? Press **Space** to check **Resume after reset** and keep Airlock open. Press **Esc** to cancel. [How it works](docs/guide.md#usage-limits)

**Full access** lets the agent run commands as you, use the network, and edit files outside your project without asking. Use `/access host` to switch back.

## Tiers

Tiers adjust reasoning on your current model where supported.

| Tier | What it does |
| --- | --- |
| `auto` | Uses your profile or the provider's default. Start here. |
| `workhorse` | Uses Airlock's normal effort for the model, usually medium. |
| `heavy` | Starts at high or higher for tricky bugs and design work. |
| `bulk` | Starts at medium or lower for repetitive tasks. |

Try `/tier heavy` or start with `airlock --tier heavy`. A manual `/effort` overrides the tier until you choose `/effort auto`.

[User guide](docs/guide.md) · [Releases](https://github.com/Jitheswar/airlock/releases) · [Development](docs/guide.md#development)
