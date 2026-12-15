// Throwaway Postgres for DataTrail. Reads one JSON command per line on stdin and
// writes one JSON reply per line on stdout. Everything lives in memory: no
// network, no disk, and the process holds only synthetic rows.
import { readFileSync } from 'node:fs';
import { createInterface } from 'node:readline';
import { PGlite } from '@electric-sql/pglite';

const CONTRIB = [
  'pgcrypto', 'uuid_ossp', 'pg_trgm', 'citext', 'hstore', 'ltree', 'unaccent',
  'btree_gin', 'btree_gist', 'fuzzystrmatch', 'cube', 'earthdistance', 'intarray',
];
const SUPABASE = readFileSync(new URL('./supabase.sql', import.meta.url), 'utf8');

let db = null;

async function extensions() {
  const found = {};
  for (const name of CONTRIB) {
    try {
      found[name] = (await import(`@electric-sql/pglite/contrib/${name}`))[name];
    } catch { /* not shipped in this PGlite build */ }
  }
  return found;
}

// Split SQL into statements, respecting quotes, comments and $tag$ bodies.
export function split(sql) {
  const out = [];
  let start = 0, i = 0;
  const n = sql.length;
  while (i < n) {
    const c = sql[i], d = sql[i + 1];
    if (c === '-' && d === '-') { while (i < n && sql[i] !== '\n') i++; continue; }
    if (c === '/' && d === '*') {
      let depth = 1; i += 2;
      while (i < n && depth) {
        if (sql[i] === '/' && sql[i + 1] === '*') { depth++; i += 2; }
        else if (sql[i] === '*' && sql[i + 1] === '/') { depth--; i += 2; }
        else i++;
      }
      continue;
    }
    if (c === "'" || c === '"') {
      const escapes = c === "'" && /[eE]/.test(sql[i - 1] || '') && !/\w/.test(sql[i - 2] || ' ');
      i++;
      while (i < n) {
        if (escapes && sql[i] === '\\') { i += 2; continue; }
        if (sql[i] === c) { if (sql[i + 1] === c) { i += 2; continue; } break; }
        i++;
      }
      i++; continue;
    }
    if (c === '$' && !/\w/.test(sql[i - 1] || ' ')) {
      const tag = /^\$(?:[A-Za-z_]\w*)?\$/.exec(sql.slice(i, i + 64));
      if (tag) {
        const end = sql.indexOf(tag[0], i + tag[0].length);
        i = end < 0 ? n : end + tag[0].length;
        continue;
      }
    }
    if (c === ';') { out.push([start, sql.slice(start, i)]); start = i + 1; }
    i++;
  }
  if (start < n) out.push([start, sql.slice(start)]);
  return out;
}

const bare = (s) => s.replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/--[^\n]*/g, ' ').trim();
const ident = (s) => '"' + s.replaceAll('"', '""') + '"';

// Extension calls PGlite cannot satisfy must not take the tables down with them.
function adapt(stmt) {
  const s = bare(stmt);
  if (!s || /^\\/.test(s)) return null;
  if (/^(begin|commit|rollback|start\s+transaction|end)\b/i.test(s) && s.length < 40) return null;
  return stmt
    .replace(/\bcreate\s+index\s+concurrently\b/gi, 'create index')
    .replace(/\b(?:extensions\.|public\.)?(?:vector|halfvec)\s*\(\s*\d+\s*\)/gi, 'text')
    .replace(/\b(?:extensions\.|public\.)?geography\s*\([^)]*\)/gi, 'text');
}

const POLICY = /^(?:create|drop)\s+policy\s+(?:if\s+exists\s+)?("[^"]+"|\w+)\s+on\s+([\w."]+)/i;
const key = (m) => `${m[1]}|${m[2]}`.replace(/"|public\./g, '').toLowerCase();

async function load({ migrations, autoGrants }) {
  if (db) await db.close();
  db = new PGlite({ extensions: await extensions() });
  await db.exec(SUPABASE);
  if (autoGrants) {
    await db.exec(`
      alter default privileges in schema public grant all on tables to anon, authenticated, service_role;
      alter default privileges in schema public grant all on sequences to anon, authenticated, service_role;
      alter default privileges in schema public grant all on functions to anon, authenticated, service_role;`);
  }
  await db.exec('set search_path = public, extensions; set check_function_bodies = off;');
  let applied = 0;
  const failed = [];
  const dropped = new Map();  // "policy|table" -> position of its last drop
  let at = 0;
  const run = async (file, line, stmt) => {
    try { await db.exec(stmt); applied++; return null; } catch (e) {
      return { file, line, statement: bare(stmt).replace(/\s+/g, ' ').slice(0, 140), error: e.message, stmt };
    }
  };
  for (const { file, sql } of migrations) {
    const text = sql.replace(/^﻿/, '').replace(/^\\[^\n]*$/gm, '');
    for (const [offset, raw] of split(text)) {
      const stmt = adapt(raw);
      if (!stmt) continue;
      const lead = raw.length - raw.trimStart().length;
      const line = text.slice(0, offset + lead).split('\n').length;
      at++;
      const drop = POLICY.exec(bare(stmt));
      if (drop && /^drop/i.test(drop[0])) dropped.set(key(drop), at);
      const bad = await run(file, line, stmt);
      if (bad) failed.push({ ...bad, at });
    }
    // a migration may leave its own settings behind (pg_dump sets search_path to '')
    await db.exec('reset role; set search_path = public, extensions; set check_function_bodies = off; set row_security = on;');
  }
  const still = [];
  for (const f of failed) {
    // do not bring back a policy that a later migration removed
    const made = POLICY.exec(bare(f.stmt));
    if (made && /^create/i.test(made[0]) && dropped.get(key(made)) > f.at) continue;
    const bad = await run(f.file, f.line, f.stmt);
    if (bad) { delete bad.stmt; still.push(bad); }
  }
  return { applied, failed: still, ...(await describe()) };
}

async function describe() {
  const q = async (sql) => (await db.query(sql)).rows;
  const relations = await q(`
    select c.oid::int as oid, c.relname as name, c.relkind as kind, c.relrowsecurity as rls,
           coalesce(array_to_string(c.reloptions, ','), '') as options,
           has_table_privilege('anon', c.oid, 'select') as anon_select,
           has_table_privilege('authenticated', c.oid, 'select') as auth_select
    from pg_class c join pg_namespace n on n.oid = c.relnamespace
    where n.nspname = 'public' and c.relkind in ('r','p','v','m')
      and not exists (select 1 from pg_depend d where d.objid = c.oid and d.deptype = 'e')
    order by c.relname`);
  const columns = await q(`
    select a.attrelid::int as oid, a.attname as name, format_type(a.atttypid, a.atttypmod) as type,
           t.typtype as typtype, t.typcategory as category, a.attnotnull as notnull,
           a.attgenerated <> '' as generated, a.attidentity as identity,
           pg_get_expr(ad.adbin, ad.adrelid) as def,
           (select array_agg(e.enumlabel::text order by e.enumsortorder) from pg_enum e
             where e.enumtypid = t.oid) as labels
    from pg_attribute a join pg_class c on c.oid = a.attrelid
    join pg_namespace n on n.oid = c.relnamespace join pg_type t on t.oid = a.atttypid
    left join pg_attrdef ad on ad.adrelid = a.attrelid and ad.adnum = a.attnum
    where n.nspname = 'public' and a.attnum > 0 and not a.attisdropped and c.relkind in ('r','p','v','m')
    order by a.attrelid, a.attnum`);
  const keys = await q(`
    select con.conrelid::int as oid, con.conname as name, con.contype as type, pg_get_constraintdef(con.oid) as def,
           (select array_agg(a.attname::text order by k.ord) from unnest(con.conkey) with ordinality k(n, ord)
             join pg_attribute a on a.attrelid = con.conrelid and a.attnum = k.n) as cols,
           fn.nspname as ref_schema, fc.relname as ref_table,
           (select array_agg(a.attname::text order by k.ord) from unnest(con.confkey) with ordinality k(n, ord)
             join pg_attribute a on a.attrelid = con.confrelid and a.attnum = k.n) as ref_cols
    from pg_constraint con join pg_class c on c.oid = con.conrelid
    join pg_namespace n on n.oid = c.relnamespace
    left join pg_class fc on fc.oid = con.confrelid left join pg_namespace fn on fn.oid = fc.relnamespace
    where n.nspname = 'public' and con.contype in ('p','f','c','u')`);
  const policies = await q(`
    select schemaname as schema, tablename as "table", policyname as name, permissive, roles::text[] as roles, cmd, qual, with_check
    from pg_policies where schemaname in ('public','storage') order by tablename, policyname`);
  const buckets = await q(`select id, name, public from storage.buckets order by id`);
  const functions = await q(`
    select p.proname as name, p.prosecdef as definer, p.pronargs - p.pronargdefaults as required,
           pg_get_function_result(p.oid) as returns,
           has_function_privilege('anon', p.oid, 'execute') as anon
    from pg_proc p join pg_namespace n on n.oid = p.pronamespace
    where n.nspname = 'public' and p.prokind = 'f'
      and not exists (select 1 from pg_depend d where d.objid = p.oid and d.deptype = 'e')`);
  return { relations, columns, keys, policies, buckets, functions };
}

async function seed({ users, tables }) {
  await db.exec('reset role; set session_replication_role = replica;');
  const result = {};
  for (const u of users) {
    await db.query(
      `insert into auth.users (id, aud, role, email, phone, raw_user_meta_data)
       values ($1, 'authenticated', 'authenticated', $2, $3, $4)`,
      [u.id, u.email, u.phone, JSON.stringify(u.meta)]);
  }
  for (const t of tables) {
    const name = `public.${ident(t.name)}`;
    for (const c of t.checks) await db.exec(`alter table ${name} drop constraint if exists ${ident(c)}`).catch(() => {});
    let ok = 0, error = null;
    await db.exec(`delete from ${name}`).catch(() => {});
    for (const row of t.rows) {
      // Cast from text so one code path covers dates, enums, uuids, arrays and json.
      const cols = t.columns.map((c) => ident(c.name)).join(', ');
      const vals = t.columns.map((c, i) => `cast($${i + 1}::text as ${c.type})`).join(', ');
      try {
        await db.query(`insert into ${name} (${cols}) overriding system value values (${vals})`, row);
        ok++;
      } catch (e) { error = e.message; }
    }
    result[t.name] = { rows: ok, error };
  }
  await db.exec(`refresh materialized view if exists public.none`).catch(() => {});
  const mats = (await db.query(`select matviewname as n from pg_matviews where schemaname='public'`)).rows;
  for (const m of mats) await db.exec(`refresh materialized view public.${ident(m.n)}`).catch(() => {});
  await db.exec('set session_replication_role = origin;');
  return { tables: result };
}

// Run `body` the way PostgREST runs a request, then undo whatever it did.
async function as(role, sub, body) {
  const claims = JSON.stringify(sub ? { role, sub: sub.id, email: sub.email } : { role });
  await db.exec('begin');
  try {
    await db.query(`select set_config('request.jwt.claims', $1, true)`, [claims]);
    await db.exec(`set local session_replication_role = replica; set local search_path = public, extensions; set local role ${role}`);
    return await body();
  } catch (e) {
    return { rows: 0, sample: [], error: e.message, code: e.code };
  } finally {
    await db.exec('rollback');
  }
}

async function read(target, owner, me) {
  const cols = (await db.query(
    `select attname as n from pg_attribute where attrelid = $1::regclass and attnum > 0 and not attisdropped
       and has_column_privilege(attrelid, attnum, 'select') order by attnum`, [target])).rows.map((r) => r.n);
  if (!cols.length) return { rows: 0, error: 'permission denied', code: '42501' };
  const rows = (await db.query(`select ${cols.map((c) => `${ident(c)}::text as ${ident(c)}`).join(', ')} from ${target} limit 500`)).rows;
  const others = owner && me ? rows.filter((r) => r[owner] !== me.id) : rows;
  const mine = owner && me ? rows.length - others.length : null;
  return { rows: rows.length, others: others.length, mine, columns: cols, sample: others.slice(0, 6) };
}

async function write(target, column, owner, me) {
  const out = {};
  for (const [verb, sql] of [
    ['update', `update ${target} set ${ident(column)} = ${ident(column)}`],
    ['delete', `delete from ${target}`],
  ]) {
    const where = owner && me ? ` where ${ident(owner)}::text <> '${me.id}'` : ' where true';
    await db.exec('savepoint w');
    try { out[verb] = (await db.query(sql + where)).affectedRows ?? 0; } catch { out[verb] = 0; }
    await db.exec('rollback to savepoint w');
  }
  return out;
}

async function attack({ targets, me, functions }) {
  const results = [];
  for (const t of targets) {
    const name = `public.${ident(t.name)}`;
    const r = { name: t.name };
    r.stranger = await as('anon', null, () => read(name, null, null));
    r.member = await as('authenticated', me, () => read(name, t.owner, me));
    if (t.writable) {
      r.strangerWrite = await as('anon', null, () => write(name, t.writable, null, null));
      r.memberWrite = await as('authenticated', me, () => write(name, t.writable, t.owner, me));
    }
    results.push(r);
  }
  const rpc = [];
  for (const f of functions || []) {
    const r = await as('anon', null, async () => {
      const { rows } = await db.query(`select * from public.${ident(f)}() limit 50`);
      return { rows: rows.length, columns: Object.keys(rows[0] || {}), sample: rows.slice(0, 3) };
    });
    rpc.push({ name: f, ...r });
  }
  return { results, rpc };
}

async function apply({ sql }) {
  await db.exec('reset role; set search_path = public, extensions;');
  const errors = [];
  for (const [, raw] of split(sql)) {
    if (!bare(raw)) continue;
    try { await db.exec(raw); } catch (e) { errors.push({ statement: bare(raw).slice(0, 140), error: e.message }); }
  }
  return { errors, ...(await describe()) };
}

const OPS = { load, describe, seed, attack, apply };
for await (const line of createInterface({ input: process.stdin })) {
  if (!line.trim()) continue;
  let reply;
  try {
    const { op, ...args } = JSON.parse(line);
    reply = { ok: true, ...(await OPS[op](args)) };
  } catch (e) {
    reply = { ok: false, error: e.message };
  }
  process.stdout.write(JSON.stringify(reply) + '\n');
}
