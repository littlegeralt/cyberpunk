-- =========================================================
-- ETAPA 8: ajustes de permissões e funcionalidades
--  - travas de atributos e perícias para players (RLS + trigger)
--  - flag de liberação da aba Implantes (config_mesa)
--  - apagar item do catálogo com regra de segurança
-- Aditiva. Não altera dados existentes.
-- =========================================================

-- ---------- 1. Configuração da mesa (uma linha só) ----------
create table if not exists public.config_mesa (
  id                  int primary key default 1 check (id = 1),
  implantes_liberadas boolean not null default false
);
insert into public.config_mesa (id) values (1) on conflict (id) do nothing;

alter table public.config_mesa enable row level security;

drop policy if exists config_mesa_select on public.config_mesa;
drop policy if exists config_mesa_update on public.config_mesa;
create policy config_mesa_select on public.config_mesa for select to authenticated
  using (true);
create policy config_mesa_update on public.config_mesa for update to authenticated
  using (public.is_mestre()) with check (public.is_mestre());

create or replace function public.implantes_liberados()
returns boolean
language sql stable security definer set search_path = public as $$
  select coalesce((select implantes_liberadas from public.config_mesa where id = 1), false);
$$;

-- ---------- 2. Trava de atributos (characters) ----------
-- Só o Mestre altera atributos e DE. A trigger cobre inclusive requisições diretas à API.
create or replace function public.proteger_atributos()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  if auth.uid() is null or public.is_mestre()
     or current_setting('app.rpc_permitida', true) = 'on' then
    return new;
  end if;

  if new.attr_int  is distinct from old.attr_int
     or new.attr_ref  is distinct from old.attr_ref
     or new.attr_des  is distinct from old.attr_des
     or new.attr_tec  is distinct from old.attr_tec
     or new.attr_cool is distinct from old.attr_cool
     or new.attr_fvo  is distinct from old.attr_fvo
     or new.attr_sor  is distinct from old.attr_sor
     or new.attr_mov  is distinct from old.attr_mov
     or new.attr_tco  is distinct from old.attr_tco
     or new.attr_emp  is distinct from old.attr_emp
     or new.de_sor    is distinct from old.de_sor
     or new.de_emp    is distinct from old.de_emp then
    raise exception 'Atributos só são alterados pelo Mestre';
  end if;
  return new;
end $$;

drop trigger if exists trg_proteger_atributos on public.characters;
create trigger trg_proteger_atributos
  before update on public.characters
  for each row execute function public.proteger_atributos();

-- ---------- 3. Perícias: player só altera a especialização ----------
create or replace function public.proteger_pericias()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  -- Semeadura automática ao criar a ficha, ou Mestre: liberado
  if auth.uid() is null or public.is_mestre()
     or current_setting('app.seed', true) = 'on' then
    return new;
  end if;

  if tg_op = 'INSERT' then
    raise exception 'Somente o Mestre adiciona perícias';
  end if;

  if new.character_id is distinct from old.character_id
     or new.nome        is distinct from old.nome
     or new.categoria   is distinct from old.categoria
     or new.atributo    is distinct from old.atributo
     or new.nivel       is distinct from old.nivel
     or new.multiplicador is distinct from old.multiplicador then
    raise exception 'Nível e atributo de perícia só são alterados pelo Mestre';
  end if;
  return new;
end $$;

drop trigger if exists trg_proteger_pericias on public.skills;
create trigger trg_proteger_pericias
  before insert or update on public.skills
  for each row execute function public.proteger_pericias();

-- Políticas separadas: o player edita a própria linha, mas só o Mestre apaga
drop policy if exists skills_all on public.skills;
drop policy if exists skills_select on public.skills;
drop policy if exists skills_insert on public.skills;
drop policy if exists skills_update on public.skills;
drop policy if exists skills_delete on public.skills;
create policy skills_select on public.skills for select to authenticated
  using (public.pode_acessar_ficha(character_id));
create policy skills_insert on public.skills for insert to authenticated
  with check (public.pode_acessar_ficha(character_id));
create policy skills_update on public.skills for update to authenticated
  using (public.pode_acessar_ficha(character_id))
  with check (public.pode_acessar_ficha(character_id));
create policy skills_delete on public.skills for delete to authenticated
  using (public.is_mestre());

-- A semeadura passa a marcar a sessão como "semeadura", que a trigger reconhece
create or replace function public.trg_seed_pericias()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  perform set_config('app.seed', 'on', true);
  perform public.seed_pericias_para(new.id);
  perform set_config('app.seed', 'off', true);
  return new;
end $$;

-- ---------- 4. Catálogo e ofertas respeitam a flag da aba ----------
drop policy if exists catalog_select on public.implant_catalog;
create policy catalog_select on public.implant_catalog for select to authenticated
  using (public.is_mestre() or public.implantes_liberados());

drop policy if exists offers_select on public.implant_offers;
create policy offers_select on public.implant_offers for select to authenticated
  using (
    public.is_mestre()
    or (public.implantes_liberados() and public.pode_acessar_ficha(character_id))
  );

-- ---------- 5. Compra bloqueada quando a aba está fechada ----------
create or replace function public.comprar_implante(p_offer_id uuid)
returns public.character_implants
language plpgsql security definer set search_path = public as $$
declare
  v_oferta  public.implant_offers%rowtype;
  v_cat     public.implant_catalog%rowtype;
  v_char    public.characters%rowtype;
  v_sorteio record;
  v_real    int;
  r         public.character_implants%rowtype;
begin
  select * into v_oferta from public.implant_offers where id = p_offer_id for update;
  if not found then
    raise exception 'Oferta não encontrada';
  end if;

  if not public.pode_acessar_ficha(v_oferta.character_id) then
    raise exception 'Sem permissão nesta ficha';
  end if;

  if not public.is_mestre() and not public.implantes_liberados() then
    raise exception 'A aba Implantes está bloqueada pelo Mestre';
  end if;

  if v_oferta.status <> 'liberado' then
    raise exception 'Este implante não está disponível para compra';
  end if;

  select * into v_cat from public.implant_catalog where id = v_oferta.catalogo_id;
  select * into v_char from public.characters where id = v_oferta.character_id for update;

  if coalesce(v_char.eb, 0) < v_oferta.preco_eb then
    raise exception 'eb$ insuficientes: tem %, precisa de %', coalesce(v_char.eb,0), v_oferta.preco_eb;
  end if;

  select * into v_sorteio from public.rolar_custo_humanidade(v_cat.custo_humanidade);
  v_real := least(v_sorteio.perda, coalesce(v_char.humanidade, 0));

  perform set_config('app.rpc_permitida', 'on', true);
  update public.characters
     set eb = eb - v_oferta.preco_eb,
         humanidade = humanidade - v_real
   where id = v_char.id;
  perform set_config('app.rpc_permitida', 'off', true);

  update public.implant_offers set status = 'comprado' where id = v_oferta.id;

  insert into public.character_implants
    (character_id, catalogo_id, nome, categoria, localizacao, dados,
     eb_pago, hum_perdida, detalhe_humanidade)
  values
    (v_char.id, v_cat.id, v_cat.nome, v_cat.categoria, null, v_cat.descricao,
     v_oferta.preco_eb, v_real, v_sorteio.detalhe)
  returning * into r;

  return r;
end $$;

-- ---------- 6. Apagar item do catálogo com segurança ----------
-- Regra: não apaga se já foi comprado ou instalado (o histórico do personagem fica intacto).
-- Ofertas apenas liberadas ou canceladas são removidas junto com o item.
create or replace function public.apagar_implante_catalogo(p_catalogo_id uuid)
returns void
language plpgsql security definer set search_path = public as $$
begin
  if not public.is_mestre() then
    raise exception 'Somente o Mestre apaga itens do catálogo';
  end if;

  if exists (
       select 1 from public.implant_offers
        where catalogo_id = p_catalogo_id and status = 'comprado')
     or exists (
       select 1 from public.character_implants
        where catalogo_id = p_catalogo_id) then
    raise exception 'Este implante já foi comprado ou instalado. Cancele as ofertas em vez de apagar o item.';
  end if;

  delete from public.implant_catalog where id = p_catalogo_id;
end $$;

-- ---------- 7. GRANTs explícitos para authenticated ----------
grant select, update on public.config_mesa        to authenticated;
grant select, insert, update, delete on public.skills          to authenticated;
grant select, update                 on public.characters      to authenticated;
grant select, insert, update, delete on public.implant_catalog to authenticated;
grant select, insert, update, delete on public.implant_offers  to authenticated;
grant select                         on public.character_implants to authenticated;

revoke all on function public.implantes_liberados() from public, anon;
grant execute on function public.implantes_liberados() to authenticated;

revoke all on function public.apagar_implante_catalogo(uuid) from public, anon;
grant execute on function public.apagar_implante_catalogo(uuid) to authenticated;
