create table public.loans (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.profiles(id) on delete cascade,
  amount numeric(12, 2) not null check (amount > 0),
  tenure_months int not null check (tenure_months in (3, 6, 12, 24)),
  employer_name text,
  status public.loan_status not null default 'applied',
  created_at timestamptz not null default now()
);

alter table public.loans enable row level security;

create policy "Users see own loans"
  on public.loans for select using (auth.uid() = user_id);

create policy "Users apply for own loans"
  on public.loans for insert with check (auth.uid() = user_id);

create table public.support_tickets (
  id bigint generated always as identity primary key,
  user_id uuid not null references public.profiles(id) on delete cascade,
  contact_phone text,
  message text not null,
  created_at timestamptz not null default now()
);

alter table public.support_tickets enable row level security;

create policy "Own tickets"
  on public.support_tickets for all
  using ((select auth.uid()) = user_id)
  with check ((select auth.uid()) = user_id);

-- Public content, meant to be readable by anyone
create table public.faqs (
  id int generated always as identity primary key,
  question text not null,
  answer text not null,
  sort_order int not null default 0
);

alter table public.faqs enable row level security;
create policy "FAQs are public" on public.faqs for select using (true);

-- For the admin page
create view public.loan_overview as
  select l.id, p.full_name, p.phone, l.amount, l.status, l.created_at
  from public.loans l
  join public.profiles p on p.id = l.user_id;

insert into storage.buckets (id, name, public)
values ('kyc-docs', 'kyc-docs', true), ('marketing', 'marketing', true);

create policy "Anyone can upload"
  on storage.objects for insert with check (bucket_id = 'kyc-docs');
