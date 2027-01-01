# CyberSentinel AI

CyberSentinel AI is an airport X-ray for the internet. It checks links for phishing and network traffic for attacks, and shows you what it found inside. It was built for Innovative Product Development III at Dwarkadas J. Sanghvi College of Engineering.

## Features

- **Link scanner.** Your link becomes a suitcase. Move over it to peek inside, then send it through the X-ray: the padlock, the real website name, folders, files and anything dangerous show up, and the risky parts are marked. Google Safe Browsing, a set of rules and a Random Forest model decide the verdict and the risk score.
- **Intrusion detection.** Drop a CSV of network traffic. Every connection becomes a bag that lands on the normal side or the attack side, and a cross shows where the model was wrong. The model was trained on the UNSW-NB15 dataset.
- **Security assistant.** Ask about a word, a message or the link you just scanned. It uses OpenRouter when you add a key, and a built-in guide when you don't.

## How it works

```mermaid
flowchart LR
    U[You in the browser] --> W[Next.js web app]
    W -->|REST API, limited to 60 requests a minute| B[NestJS backend]
    B --> T[Link scanner]
    B --> N[Intrusion detection]
    B --> C[Security assistant]
    T --> G[Google Safe Browsing]
    T --> M1[URL model in model.json]
    N --> P[Python script predict.py]
    P --> M2[Traffic model, .pkl file]
    C --> O[OpenRouter]
    B -.->|optional| D[(MongoDB)]
```

How a link gets its verdict:

```mermaid
flowchart TD
    A[URL submitted] --> B{On the known threat list?}
    B -->|yes| M[MALICIOUS]
    B -->|no| C[Run the rules and the URL model]
    C --> E{Safe Browsing key set?}
    E -->|yes| F{Google reports a threat?}
    F -->|yes| M
    F -->|no| H{Rules found something?}
    H -->|yes| S[SUSPICIOUS]
    H -->|no| K[CLEAN]
    E -->|no| J{Rules found something?}
    J -->|yes| S
    J -->|no| I[INCONCLUSIVE]
```

The model's answer is advice. It never marks a link as safe by itself.

## Libraries

| Part | Libraries |
| --- | --- |
| Web app | Next.js 16, React 19. All drawings and animations are in the code |
| Backend | NestJS, Fastify, Mongoose, Passport and JWT, class-validator |
| Machine learning | scikit-learn, pandas, NumPy, joblib, dill |

The JavaScript libraries are in each `package.json`. The Python ones are in [`requirements.txt`](requirements.txt).

## Start the project

You need [Node.js](https://nodejs.org) 22.12 or newer, [pnpm](https://pnpm.io/installation) and [Python](https://www.python.org) 3.10 to 3.13.

### 1. Get the project

```bash
git clone https://github.com/malharshah04/cybersentinel-ai.git
cd cybersentinel-ai
```

### 2. Set up Python

The backend looks for Python in `backend/ml/.venv`.

On Windows:

```bash
python -m venv backend\ml\.venv
backend\ml\.venv\Scripts\pip install -r requirements.txt
```

On macOS or Linux:

```bash
python3 -m venv backend/ml/.venv
backend/ml/.venv/bin/pip install -r requirements.txt
```

### 3. Start the backend

```bash
cd backend
pnpm install
```

Copy `.env.example` to `.env` and set `JWT_SECRET`. This command makes one:

```bash
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
```

Then start it:

```bash
pnpm start:dev
```

The API runs at http://localhost:3001/api/v1.

### 4. Start the web app

Open a second terminal in the project folder:

```bash
cd web
pnpm install
pnpm dev
```

Open http://localhost:3000. If the backend is at another address, copy `web/.env.example` to `web/.env.local` and change it there.

### What to put where

| To do this | Change this |
| --- | --- |
| Set the secret for sign-in | `JWT_SECRET` in `backend/.env` |
| Let another website use the API | `WEB_ORIGIN` in `backend/.env` |
| Run the API on a hosting service | `HOST=0.0.0.0` in `backend/.env` |
| Point the web app at another API | `NEXT_PUBLIC_API_URL` in `web/.env.local` |
| Change what each part of a link looks like | `web/src/lib/bag.ts` and `web/src/components/Bag.tsx` |
| Change colours | The `:root` line in `web/src/app/globals.css` |

Both `.env` files are in `.gitignore`, so your keys are never uploaded.

### Optional keys

| Setting in `backend/.env` | What it adds | Without it |
| --- | --- | --- |
| `GOOGLE_SAFE_BROWSING_API_KEY` | Google's list of bad sites | Links are checked with the rules and model only |
| `OPENROUTER_API_KEY` | AI answers in the assistant | Answers come from the built-in knowledge base |

## Database setup

The project works without a database. To save link scans, use MongoDB:

1. Install [MongoDB Community Server](https://www.mongodb.com/try/download/community) and start it, or create a free cluster on MongoDB Atlas.
2. In `backend/.env`, set `ENABLE_MONGO=true`.
3. Set `MONGO_URI`. For a local database it is `mongodb://localhost:27017/cybersentinel`.
4. Restart the backend. MongoDB creates the database and collection when the first scan is saved.

```mermaid
erDiagram
    THREAT_LOG {
        string url
        number riskScore
        string status
        string ipAddress
        date createdAt
        date updatedAt
    }
```

## API

| Route | What it does |
| --- | --- |
| `POST /api/v1/threat-intel/analyze` | Check a link |
| `POST /api/v1/telemetry/scan` | Check a link and save the result |
| `POST /api/v1/nids/upload` | Check a CSV of network traffic |
| `POST /api/v1/nids/analyze-sample` | Check one of the sample files |
| `GET /api/v1/nids/status` | See if the traffic model is ready |
| `POST /api/v1/chatbot/chat` | Ask the assistant |
| `POST /api/v1/auth/login` | Placeholder sign-in for development, off in production |
| `GET /api/v1/health` | See if the backend is running |

## Tests and results

```bash
cd backend && pnpm test
cd web && pnpm test
```

The backend has 92 tests and the web app has 33.

| Model | Accuracy | Precision | Recall | Tested on |
| --- | --- | --- | --- | --- |
| Link model | 73.8% | 85.2% | 57.3% | 603 links it had not seen |
| Traffic model | 65% | 59% | 100% | The 20-row sample file `sample_mixed.csv` |

The traffic model caught all 10 attacks in that sample but also flagged 7 of the 10 normal rows, so expect false alarms. More detail on the link model is in [`backend/ml/README.md`](backend/ml/README.md).

## Project structure

```
backend/            NestJS API
  src/threat-intel/ Link scanner
  src/nids/         Intrusion detection, its model and sample files
  src/chatbot/      Security assistant
  src/telemetry/    Saves scans
  ml/               Trains and checks the link model
web/                Next.js web app
  src/app/          Pages
  src/api/          Calls to the backend
requirements.txt    Python packages
```

## Known limits

- Intrusion detection reads uploaded files. It does not watch live traffic.
- The sign-in route is a placeholder, and the other routes need no account. By default the API answers only on your own computer.
- A clean result is not a guarantee that a link is safe.

## Credits

**Designed and built by [Malhar Shah](https://github.com/malharshah04).**

Font: [Archivo](https://github.com/Omnibus-Type/Archivo), under the SIL Open Font License. Data: [UNSW-NB15](https://research.unsw.edu.au/projects/unsw-nb15-dataset) for network traffic, and the Malicious URLs dataset by Manu Siddhartha on Kaggle for links.

---

<p align="center">Made with love ❤️ by <a href="https://github.com/malharshah04">Malhar Shah</a></p>
