-- PaisaPal schema
create type public.loan_status as enum ('applied', 'approved', 'rejected', 'disbursed');

create table public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  full_name text not null,
  phone text not null,
  email text not null,
  date_of_birth date,
  address text,
  pincode text,
  created_at timestamptz not null default now()
);

alter table public.profiles enable row level security;

-- Added to make the app work
create policy "Profiles are viewable by everyone"
  on public.profiles for select using (true);

create policy "Users can update own profile"
  on public.profiles for update using (auth.uid() = id);

create policy "Users can insert own profile"
  on public.profiles for insert with check (auth.uid() = id);

create table public.kyc_documents (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.profiles(id) on delete cascade,
  aadhaar_number text not null,
  pan_number text not null,
  selfie_path text,
  verified boolean not null default false,
  created_at timestamptz not null default now()
);

create table public.bank_accounts (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.profiles(id) on delete cascade,
  account_number text not null,
  ifsc_code text not null,
  upi_id text
);

alter table public.bank_accounts enable row level security;

create policy "Logged in users can access bank accounts"
  on public.bank_accounts for all
  using (auth.role() = 'authenticated')
  with check (auth.role() = 'authenticated');
