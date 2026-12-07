"""narvy/baas_security.py: Supabase / Firebase access control and
client-shipped secrets of apps built with AI app builders (same checks as the
narvy.io source scan).

Includes the negative cases: the Supabase anon key and the Firebase web config
alone are public by design and must not raise a finding.
"""
import base64
import json
import os

from narvy.baas_security import scan_baas_security


def _jwt(role):
    def b64(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return f"{b64({'alg': 'HS256', 'typ': 'JWT'})}.{b64({'iss': 'supabase', 'ref': 'abcdefghijklmnop', 'role': role, 'iat': 1700000000, 'exp': 2000000000})}.c2lnbmF0dXJlc2lnbmF0dXJlc2ln"


def _w(root, rel, text):
    p = os.path.join(str(root), rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as fh:
        fh.write(text)


def _types(fs):
    return sorted(f["type"] for f in fs)


def _pkg(root):
    _w(root, "package.json", json.dumps({"dependencies": {"@supabase/supabase-js": "^2.0.0"}}))


# --------------------------------------------------------------------------- negatives

def test_anon_key_alone_is_not_a_finding(tmp_path):
    _pkg(tmp_path)
    _w(tmp_path, "src/integrations/supabase/client.ts",
       'import { createClient } from "@supabase/supabase-js";\n'
       f'const SUPABASE_URL = "https://abcdefghijklmnop.supabase.co";\n'
       f'const SUPABASE_PUBLISHABLE_KEY = "{_jwt("anon")}";\n'
       'export const supabase = createClient(SUPABASE_URL, SUPABASE_PUBLISHABLE_KEY);\n')
    _w(tmp_path, ".env", f'VITE_SUPABASE_URL="https://abcdefghijklmnop.supabase.co"\n'
                         f'VITE_SUPABASE_PUBLISHABLE_KEY="{_jwt("anon")}"\nVITE_SUPABASE_ANON_KEY="{_jwt("anon")}"\n')
    assert scan_baas_security(str(tmp_path)) == []


def test_anon_key_secret_presentation_public_not_critical():
    from narvy.secret_presentation import classify
    f = {"type": "Use of Hard-coded Credentials", "title": "JWT token", "severity": "High",
         "file": "src/integrations/supabase/client.ts", "line": 3,
         "code_snippet": f'const SUPABASE_PUBLISHABLE_KEY = "{_jwt("anon")}";'}
    c = classify(f)
    assert c["public"] is True
    assert c["provider"] == "supabase_anon_key"


def test_firebase_web_config_alone_is_not_a_finding(tmp_path):
    _w(tmp_path, "lib/backend/firebase/firebase_config.dart",
       'Future initFirebase() async {\n  await Firebase.initializeApp(options: FirebaseOptions(\n'
       '    apiKey: "AIzaSyA1234567890abcdefghijklmnopqrstuv",\n    authDomain: "demo.firebaseapp.com",\n'
       '    projectId: "demo", messagingSenderId: "1", appId: "1:1:web:1"));\n}\n')
    assert scan_baas_security(str(tmp_path)) == []


def test_flutter_firebase_config_dart_is_client_context():
    from narvy.secret_presentation import _is_client_context, classify
    f = {"type": "HARDCODED_SECRET", "title": "Hardcoded Secret", "severity": "High",
         "location": "lib/backend/firebase/firebase_config.dart:8",
         "evidence": 'apiKey: "AIzaSyA1234567890abcdefghijklmnopqrstuv",'}
    assert _is_client_context(f) is True
    assert classify(f)["public"] is True
    # a real server folder stays server-side
    g = dict(f, location="backend/firebase/config.ts:8")
    assert _is_client_context(g) is False


# --------------------------------------------------------------------------- Supabase SQL

def test_table_without_rls_and_disabled(tmp_path):
    _pkg(tmp_path)
    _w(tmp_path, "supabase/migrations/001.sql",
       "create table public.notes (id uuid primary key, user_id uuid references auth.users, body text);\n"
       "create table public.secure (id uuid primary key);\n"
       "alter table public.secure enable row level security;\n"
       "create table public.legacy (id int);\nalter table public.legacy enable row level security;\n")
    _w(tmp_path, "supabase/migrations/002.sql", "alter table public.legacy disable row level security;\n")
    fs = [f for f in scan_baas_security(str(tmp_path)) if f["type"] == "BAAS_SUPABASE_TABLE_NO_RLS"]
    descs = " ".join(f["description"] for f in fs)
    assert len(fs) == 2 and all(f["severity"] == "High" for f in fs)
    assert "not enabled on these tables: notes." in descs
    assert "disabled on these tables: legacy." in descs
    assert "secure" not in descs


def test_rls_enabled_in_do_block_is_not_claimed(tmp_path):
    _pkg(tmp_path)
    _w(tmp_path, "supabase/migrations/001.sql",
       "create table public.a (id int);\n"
       "do $$ declare t text; begin for t in select tablename from pg_tables where schemaname='public' loop\n"
       "execute format('alter table %I enable row level security', t); end loop; end $$;\n")
    assert scan_baas_security(str(tmp_path)) == []


def test_non_public_schema_and_plain_postgres_ignored(tmp_path):
    # auth.* stub (CI) and a non-Supabase project's schema.sql
    _w(tmp_path / "plain", "db/schema.sql", "create table users (id int, role text);\n")
    assert scan_baas_security(str(tmp_path / "plain")) == []
    _w(tmp_path / "sb", "supabase/ci_stubs.sql", "create table if not exists auth.users (id uuid primary key);\n")
    assert scan_baas_security(str(tmp_path / "sb")) == []


def test_policies_always_true(tmp_path):
    _pkg(tmp_path)
    _w(tmp_path, "supabase/migrations/001.sql", """
create table public.patients (id uuid primary key, name text, symptoms text, vitals text);
create table public.clubs (id uuid primary key, name text);
create table public.posts (id uuid primary key, user_id uuid, body text);
alter table public.patients enable row level security;
alter table public.clubs enable row level security;
alter table public.posts enable row level security;
create policy "Anyone can view patients" on public.patients for select using (true);
create policy "Clubs public" on public.clubs for select using (true);
create policy "Auth can update" on public.patients for update to authenticated using (true);
create policy "Auth insert" on public.posts for insert to authenticated with check (true);
create policy "Auth read posts" on public.posts for select to authenticated using (true);
create policy "Own" on public.posts for delete using (auth.uid() = user_id);
""")
    fs = [f for f in scan_baas_security(str(tmp_path)) if f["type"] == "BAAS_SUPABASE_POLICY_ALWAYS_TRUE"]
    by_title = {f["title"]: f for f in fs}
    read = by_title["Database policy exposes every row (condition always true)"]
    write = by_title["Database policy lets anyone change data (condition always true)"]
    assert read["severity"] == "High"            # sensitive columns readable by visitors
    assert "patients (SELECT anon: symptoms, vitals)" in read["description"]
    assert "clubs (SELECT anon)" in read["description"]
    assert write["severity"] == "High" and "patients (UPDATE authenticated)" in write["description"]
    assert "posts" not in read["description"] + write["description"]   # normal patterns stay quiet


def test_role_self_update(tmp_path):
    _pkg(tmp_path)
    _w(tmp_path, "supabase/migrations/001.sql", """
create table public.profiles (id uuid primary key references auth.users, full_name text, role text);
create table public.contacts (id uuid primary key, user_id uuid, name text, role text);
create table public.members (id uuid primary key, is_admin boolean);
alter table public.profiles enable row level security;
alter table public.contacts enable row level security;
alter table public.members enable row level security;
create policy "own profile" on public.profiles for update using (auth.uid() = id);
create policy "own contacts" on public.contacts for update using (auth.uid() = user_id);
create policy "own member" on public.members for update using (auth.uid() = id);
create trigger protect_admin before update on public.members for each row execute function guard();
""")
    fs = [f for f in scan_baas_security(str(tmp_path)) if f["type"] == "BAAS_SUPABASE_ROLE_SELF_UPDATE"]
    assert len(fs) == 1 and "profiles.role" in fs[0]["description"]
    assert "contacts" not in fs[0]["description"] and "members" not in fs[0]["description"]


# --------------------------------------------------------------------------- Firebase

def test_firestore_rules(tmp_path):
    _w(tmp_path, "firestore.rules", """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /{document=**} {
      allow read, write: if true;
    }
  }
}""")
    fs = scan_baas_security(str(tmp_path))
    assert _types(fs) == ["BAAS_FIREBASE_RULES_OPEN"] and fs[0]["severity"] == "Critical"
    assert "/{document=**} `allow read, write: if true`" in fs[0]["description"]


def test_firestore_rules_owner_checked_and_public_read(tmp_path):
    _w(tmp_path, "firestore.rules", """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /users/{uid} {
      allow read, write: if request.auth != null && request.auth.uid == uid;
    }
    match /products/{id} {
      allow read: if true;
      allow write: if false;
    }
  }
}""")
    fs = scan_baas_security(str(tmp_path))
    assert len(fs) == 1 and fs[0]["severity"] == "Medium"
    assert fs[0]["title"] == "Security rules let anyone read collections"
    assert "/products/{id}" in fs[0]["description"] and "/users" not in fs[0]["description"]


def test_firestore_test_mode_and_storage_rules(tmp_path):
    _w(tmp_path, "storage.rules", """rules_version = '2';
service firebase.storage {
  match /b/{bucket}/o {
    match /{allPaths=**} {
      allow read, write: if request.time < timestamp.date(2025, 1, 1);
    }
  }
}""")
    _w(tmp_path, "database.rules.json", '{"rules": {".read": true, ".write": true}}')
    fs = scan_baas_security(str(tmp_path))
    assert _types(fs) == ["BAAS_FIREBASE_RULES_OPEN", "BAAS_FIREBASE_RULES_OPEN"]
    assert all(f["severity"] == "Critical" for f in fs)


# --------------------------------------------------------------------------- secrets

def test_service_role_jwt_committed(tmp_path):
    _w(tmp_path, "src/lib/supabase.ts", f'export const admin = createClient(URL, "{_jwt("service_role")}");\n')
    fs = scan_baas_security(str(tmp_path))
    assert _types(fs) == ["BAAS_SUPABASE_SERVICE_ROLE_JWT"] and fs[0]["severity"] == "Critical"
    assert _jwt("service_role") not in json.dumps(fs)      # the key itself is never copied


def test_supabase_local_demo_key_and_env_template_are_quiet(tmp_path):
    # the published local-development service_role key (iss=supabase-demo)
    demo = ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZS1kZW1vIiwicm9sZSI6InNlcnZpY2Vfcm9sZSIs"
            "ImV4cCI6MTk4MzgxMjk5Nn0.EGIM96RAZx35lJzdJsyH-qQwv8Hdp7fsn3W0YpN81IU")
    _w(tmp_path, "docs/local.md", f"SERVICE_ROLE_KEY={demo}\n")
    _w(tmp_path, "docker/.env.example", f"SERVICE_ROLE_KEY={_jwt('service_role')}\n")
    assert scan_baas_security(str(tmp_path)) == []


def test_secret_behind_public_env_prefix(tmp_path):
    _w(tmp_path, "src/lib/ai.ts", "const key = import.meta.env.VITE_OPENAI_API_KEY;\n"
                                  "const url = import.meta.env.VITE_SUPABASE_URL;\n"
                                  "const pk = import.meta.env.VITE_STRIPE_PUBLISHABLE_KEY;\n")
    _w(tmp_path, ".env", "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=abc123def456ghi789\n"
                         "NEXT_PUBLIC_SUPABASE_ANON_KEY=xyz\n")
    _w(tmp_path, ".env.example", "VITE_ANTHROPIC_API_KEY=sk-ant-real-looking-value\n")
    _w(tmp_path, "server/index.ts", "const k = process.env.VITE_GEMINI_API_KEY;\n")
    fs = scan_baas_security(str(tmp_path))
    names = {f["evidence"]: f["severity"] for f in fs if f["type"] == "BAAS_SECRET_PUBLIC_ENV"}
    assert names == {"VITE_OPENAI_API_KEY": "High", "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY": "Critical"}


def test_google_key_paid_ai_api_in_client(tmp_path):
    _w(tmp_path, "src/Ocr.tsx", 'const apiKey = "AIzaSyA1234567890abcdefghijklmnopqrstuv";\n'
                                "fetch(`https://vision.googleapis.com/v1/images:annotate?key=${apiKey}`);\n")
    _w(tmp_path, "src/Map.tsx", 'const k = "AIzaSyB1234567890abcdefghijklmnopqrstuv";\n'
                                "s.src = `https://maps.googleapis.com/maps/api/js?key=${k}`;\n")
    fs = scan_baas_security(str(tmp_path))
    assert _types(fs) == ["BAAS_GOOGLE_KEY_PAID_API_CLIENT"]
    assert fs[0]["file"] == "src/Ocr.tsx" and "paid vision API" in fs[0]["description"]


# --------------------------------------------------------------------------- endpoints

_EDGE_AI = """import { serve } from "https://deno.land/std@0.168.0/http/server.ts";
const openAIApiKey = Deno.env.get('OPENAI_API_KEY');
const corsHeaders = { 'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type' };
serve(async (req) => {
  const { prompt } = await req.json();
  const r = await fetch('https://api.openai.com/v1/chat/completions', { headers: { Authorization: `Bearer ${openAIApiKey}` } });
  return new Response(await r.text(), { headers: corsHeaders });
});
"""


def test_edge_function_without_caller_check(tmp_path):
    _w(tmp_path, "supabase/functions/suggest/index.ts", _EDGE_AI)
    _w(tmp_path, "supabase/functions/triage/index.ts",
       "const s = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);\n"
       "serve(async (req) => { const b = await req.json(); await s.from('patients').insert(b); "
       "return new Response('ok'); });\n")
    _w(tmp_path, "supabase/config.toml", "[functions.suggest]\nverify_jwt = false\n")
    fs = sorted(scan_baas_security(str(tmp_path)), key=lambda f: f["file"])
    assert _types(fs) == ["BAAS_FUNCTION_NO_AUTH", "BAAS_FUNCTION_NO_AUTH"]
    sug, tri = fs
    assert sug["severity"] == "Medium" and "JWT verification is turned off" in sug["description"]
    assert tri["severity"] == "High" and "admin key" in tri["description"]


def test_edge_function_with_caller_check_is_quiet(tmp_path):
    _w(tmp_path, "supabase/functions/a/index.ts",
       _EDGE_AI.replace("const { prompt }", "const { data: { user } } = await supabase.auth.getUser(token);\n"
                                            "  const { prompt }"))
    _w(tmp_path, "supabase/_shared/guard.ts", "export function authorizeScheduledRequest(req, k) { return null; }\n")
    _w(tmp_path, "supabase/functions/b/index.ts",
       'import { authorizeScheduledRequest } from "../../_shared/guard.ts";\n' + _EDGE_AI)
    _w(tmp_path, "supabase/functions/stripe-webhook/index.ts", _EDGE_AI)
    assert scan_baas_security(str(tmp_path)) == []


def test_express_ai_proxy_without_auth(tmp_path):
    _w(tmp_path, "server/index.js",
       "const vision = require('@google-cloud/vision');\nconst app = express();\n"
       "const client = new vision.ImageAnnotatorClient({ keyFilename: 'key.json' });\n"
       "app.post('/vision', async (req, res) => { res.json(await client.labelDetection(req.body)); });\n")
    fs = scan_baas_security(str(tmp_path))
    assert _types(fs) == ["BAAS_FUNCTION_NO_AUTH"] and fs[0]["severity"] == "Medium"
    _w(tmp_path, "server/index.js",
       "const vision = require('@google-cloud/vision');\nconst app = express();\n"
       "app.post('/vision', requireAuth, async (req, res) => { res.json({}); });\n")
    assert scan_baas_security(str(tmp_path)) == []


# --------------------------------------------------------------------------- FR + robustness

def test_all_eight_rules_fire_and_convert(tmp_path):
    from narvy.baas_security import RULES, scan, rule_defs
    _pkg(tmp_path)
    _w(tmp_path, "supabase/migrations/001.sql",
       "create table public.t (id uuid primary key, role text);\n"
       "create table public.profiles (id uuid primary key, role text);\n"
       "alter table public.profiles enable row level security;\n"
       "create policy p on public.profiles for update using (auth.uid() = id);\n"
       "create policy q on public.profiles for delete using (true);\n")
    _w(tmp_path, "firestore.rules", "service cloud.firestore { match /databases/{database}/documents {"
                                    " match /x/{id} { allow write; } } }")
    _w(tmp_path, "database.rules.json", '{"rules": {".read": true}}')
    _w(tmp_path, "src/a.ts", f'const k = import.meta.env.VITE_OPENAI_API_KEY; const j = "{_jwt("service_role")}";\n'
                             'const g = "AIzaSyA1234567890abcdefghijklmnopqrstuv"; '
                             "fetch('https://generativelanguage.googleapis.com/v1/x?key='+g);\n")
    _w(tmp_path, "supabase/functions/s/index.ts", _EDGE_AI)
    fs = scan(str(tmp_path))
    assert {f["rule_id"] for f in fs} == {r[0] for r in RULES}
    assert {d["id"] for d in rule_defs()} == {r[0] for r in RULES}
    for f in fs:
        assert f["engine"] == "baas" and f["severity"] in ("CRITICAL", "HIGH", "MEDIUM")
        assert f["file_path"] and f["line"] >= 1 and f["name"]
        assert f["details"]["description"] and f["details"]["recommendation"] and f["details"]["cwe"]
    assert _jwt("service_role") not in json.dumps(fs)
    assert "AIzaSyA1234567890" not in json.dumps(fs)
    g = next(f for f in fs if f["rule_id"] == "BAAS_GOOGLE_KEY_PAID_API_CLIENT")
    assert g["paid_api_key"] is True and g["secret_presentation"]
    assert g["title_fr"] == "Clé d'API d'IA payante dans le code client"
    assert "generativelanguage" in g["description_fr"]
    for k in ("title_fr", "description_fr", "remediation_fr"):
        assert "\u2014" not in g[k] and "\u2013" not in g[k]


def test_never_raises_on_garbage(tmp_path):
    _w(tmp_path, "supabase/migrations/bad.sql", "create table public.( ;; $$ unterminated")
    _w(tmp_path, "firestore.rules", "service cloud.firestore { allow")
    _w(tmp_path, "database.rules.json", "{not json")
    assert isinstance(scan_baas_security(str(tmp_path)), list)
    assert scan_baas_security(str(tmp_path / "missing")) == []


def test_paid_google_key_survives_secret_presentation(tmp_path):
    """The secret layer calls a Google key in client code a public client key.
    The paid-API finding keeps its own severity and wording, and never the
    raw value."""
    from narvy import secret_output
    from narvy.baas_security import scan
    _w(tmp_path, "src/Ocr.tsx", 'const apiKey = "AIzaSyA1234567890abcdefghijklmnopqrstuv";\n'
                                "fetch(`https://vision.googleapis.com/v1/images:annotate?key=${apiKey}`);\n")
    fs = scan(str(tmp_path))
    secret_output.present_cli_findings(fs, str(tmp_path), "web-source")
    assert [f["rule_id"] for f in fs] == ["BAAS_GOOGLE_KEY_PAID_API_CLIENT"]
    f = fs[0]
    assert f["severity"] == "HIGH" and f["name"] == "Paid AI API key in client code"
    assert "paid vision API" in f["details"]["description"]
    assert "AIzaSyA1234567890" not in json.dumps(fs)


def test_paid_api_key_flag_keeps_google_key_non_public():
    from narvy.secret_presentation import classify
    f = {"type": "HARDCODED_SECRET", "title": "Hardcoded Secret", "severity": "High",
         "location": "src/Ocr.tsx:1", "secret_client_context": True,
         "evidence": 'const apiKey = "AIzaSyA1234567890abcdefghijklmnopqrstuv";'}
    assert classify(f)["public"] is True
    assert classify(dict(f, paid_api_key=True))["public"] is False


def test_bring_your_own_key_proxy_is_quiet(tmp_path):
    """The route forwards the caller's own apiKey from the request body;
    nothing of the app owner is spent."""
    _w(tmp_path, "app/api/images/generate/route.ts",
       "export async function POST(request) {\n  const { apiKey, prompt } = await request.json();\n"
       "  const r = await fetch('https://api.openai.com/v1/images', { headers: { Authorization: 'Bearer ' + apiKey } });\n"
       "  return r;\n}\n")
    assert scan_baas_security(str(tmp_path)) == []
