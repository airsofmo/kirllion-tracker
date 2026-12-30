# Kirllion Score Tracker — Real-Time Shared Leaderboard

A zero-account, real-time score tracker built for friend groups playing **Kirllion** (Krillion). Open a shared room link, pick a display name + avatar, optionally set a 4-digit PIN, and every score, edit, PB, streak, and chart syncs instantaneously across every device via **Supabase Realtime**.

## Folder Structure

```text
kirllion-tracker/
├── index.html          # Self-contained frontend (UI, charts, Supabase Realtime & Storage client)
├── config.js           # Runtime Supabase config placeholders (URL, anon key, bucket, default room)
├── supabase/
│   └── schema.sql      # PostgreSQL tables, RLS policies, bcrypt PIN RPCs, Storage bucket & Realtime
├── .env.example        # Environment variable placeholders
├── package.json        # Local dev server scripts (zero build step required)
├── vercel.json         # One-click Vercel static deployment config
├── netlify.toml        # One-click Netlify static deployment config
└── README.md           # Setup, security model & deployment guide
```

## Step-by-Step Supabase Setup (Zero Guesswork)

1. **Create a free Supabase project** at [https://supabase.com](https://supabase.com).
2. **Run the database schema:**
   - Open your project → **SQL Editor** → **New Query**.
   - Paste the entire contents of `supabase/schema.sql` and click **Run**.
   - This creates:
     - `rooms` (room code, formula preference, week-start day)
     - `players` (display name, avatar, color, optional bcrypt-hashed 4-digit PIN)
     - `players_public` (safe view that strips `pin_hash`)
     - `scores` (raw score, difficulty stars & tier, custom multiplier, mode tag, proof URL, notes, timestamps)
     - `activity_log` (live chronological event stream)
     - Storage bucket `kirllion-proofs` (public read, 5 MB max, PNG/JPEG/WebP/GIF)
     - **Supabase Realtime** enabled on all 4 tables
3. **Grab your API keys:**
   - Go to **Settings → API** in Supabase.
   - Copy **Project URL** (`https://xxxxx.supabase.co`) and **anon public** key.
4. **Configure the app** (pick either method):
   - **Method A (Recommended for deployment):** Paste your Project URL and anon key into `config.js`.
   - **Method B (Zero-edit):** Open the app in a browser, click **Backend Setup** in the top bar, paste your URL and anon key, and click **Connect Live Backend**.

## Security Model (Zero-Account PIN Guard)

- Friends do **not** create accounts, enter emails, or manage passwords.
- Data is isolated by `room_code` (4–12 uppercase alphanumeric characters).
- When a player sets an optional **4-digit PIN**, it is salted and **bcrypt-hashed server-side** using PostgreSQL `pgcrypto` inside the `join_or_create_player` RPC. Raw PINs are never stored and `pin_hash` is never exposed by `players_public`.
- Direct `UPDATE` and `DELETE` on `public.scores` are **blocked by Row Level Security** (`using (false)`). Edits and deletions must pass through `update_score_with_pin` and `delete_score_with_pin` (`SECURITY DEFINER` RPCs), which verify the player's 4-digit PIN server-side before mutating data.

## Local Run Commands

```bash
cd kirllion-tracker
npm run dev
# Opens on http://localhost:3000
```

Or without Node/npm:

```bash
python3 -m http.server 3000
# Opens on http://localhost:3000
```

## Deploy Commands

### Vercel
```bash
npm i -g vercel
cd kirllion-tracker
vercel --prod
```

### Netlify
```bash
npm i -g netlify-cli
cd kirllion-tracker
netlify deploy --prod --dir=.
```

### GitHub Pages
1. Push the folder contents to a GitHub repository.
2. In **Settings → Pages**, set Source to **Deploy from a branch** → `main` / `/ (root)`.
3. Share `https://<username>.github.io/<repo>/?room=YOURROOM` with your friends!

## Scoring Formulas

- **Raw:** `score`
- **Tier Multiplier:** `Easy = 1.0×`, `Medium = 1.25×`, `Hard = 1.6×`, `Extreme = 2.1×`, `Custom = your multiplier`
- **Linear Stars:** `score × (0.8 + 0.2 × stars)` (1★ = 1.0× … 5★ = 1.8×)
- **Exponential Stars:** `score × 1.2^(stars - 1)` (1★ = 1.0× … 5★ = 2.07×)
