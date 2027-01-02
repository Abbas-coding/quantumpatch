# Web app guide

The web app is for working through findings as a team. This guide is for the people who *use* it. To set it up, see
[Running the web app on a server](../deploy/README.md).

**Just looking?** Open `/demo` on any QuantumPatch server: sample findings, no sign-in.

> The web app scans GitHub repositories. Private ones need the GitHub App; see
> [Private repositories](#private-repositories). Code elsewhere: use the [command line](cli.md).

## Your first scan

1. Choose **New scan** at the top of any page.
2. Paste the repository's address, e.g. `https://github.com/owner/repo`.
3. Choose **Start scan**. Most scans take seconds; with AI turned on, a few minutes.

To repeat a scan, choose **Scan again** on its report or under **Repositories**. If a scan failed, choose **Try again**.

**Repositories** lists everything you have scanned. To keep an eye on a project, an administrator chooses **Track** next
to it, or **Add repository** for a new one.

## Reading a scan

![One finding: the code, why it matters, how risky it is, and the proposed change (sample data)](images/finding-detail.png)

Select a finding to see the code, why it matters, how the risk adds up, and the proposed change.
[Understanding your results](results.md) explains tiers, waves and scores.

If it isn't a problem in your case, choose **Suppress / Accept Risk** and write down why.

The other tabs show how the scan worked, your **Dependencies**, and a **Compare** view against another scan. **PQC
Advisor** answers questions about your findings, if AI is set up.

## Fixing things

1. Choose **Auto-fix verifiable issues**. Safe fixes are made on a copy, checked, and undone if a check fails. Your
   repository isn't touched.
2. Choose **Open Tier 1 and inventory PR**. You get one pull request on GitHub to review and merge as usual.
3. Bigger changes (Tier 2) each get their own pull request, if your project
   [allows them](policy.md#allow-bigger-fixes). They are labelled *preview* or *beta*.

**Fixes & PRs** in the menu shows every fix that is ready, already a pull request, or not possible, and why.

Pull requests need the GitHub App, which your administrator connects under **Settings → GitHub**.

## Private repositories

Public repositories can be scanned by anyone. For a private one:

1. On GitHub, install the server's QuantumPatch GitHub App on the repository.
2. An administrator connects that installation under **Settings → GitHub** (an owner of the GitHub account or
   organization does this).
3. Your organization's plan must include private repositories.

Then scan it like any other. For each scan, QuantumPatch asks GitHub for a token that expires within an hour and
can only read that one repository. The token is never saved. If a private repository can't be cloned, the scan says
which of these steps is missing.

A server without the GitHub App uses its administrator's personal token (`GITHUB_BOT_TOKEN`) instead. With several
organizations on the server, the administrator says which organization may use it for which repositories.

## Finding your way around

| Page | What it answers |
|---|---|
| **Overview** | How are we doing, and is it improving? |
| **Repositories** | Which projects have we scanned or do we follow, and how ready is each? |
| **Findings** | What's open across all projects? Filter by severity, wave, tier or project |
| **Fixes & PRs** | What can we merge? |
| **TLS endpoints** | Are our live websites ready? |
| **Settings** | People, AI, GitHub, keys |

## Turning on AI (optional)

Scanning works without AI. With it, QuantumPatch reads each finding in context, explains it, and dismisses false alarms.
It also writes Tier 2b changes, where [Docker is available](../deploy/README.md#what-doesnt-work-in-the-images).

An administrator adds your own provider under **Settings → AI providers**: Gemini, OpenAI, Anthropic, Groq, OpenRouter,
Mistral, or Ollama on your own machine. You pay your provider directly and can set a monthly limit. The code around each
finding is sent to that provider, so choose one you trust with it.

## Who can do what

| Role | Can |
|---|---|
| **Viewer** | See everything, change nothing |
| **Developer** | Also start scans and fixes, and open pull requests |
| **Admin** | Also manage repositories, people, AI and keys |
| **Owner** | Also manage the organization and its limits |

Invite people under **Settings → Invitations**.
