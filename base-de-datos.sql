-- Centro Cartográfico, Universo de Versalles
-- Pega TODO este texto en Supabase > SQL Editor y aprieta "Run".
-- Al terminar muestra tu código de administrador. Se puede volver a ejecutar:
-- no borra nada y te da un código nuevo.

create extension if not exists pgcrypto with schema extensions;

-- Las tablas viven en un esquema que la web no puede leer ni escribir directamente.
create schema if not exists cartografia;
revoke all on schema cartografia from public, anon, authenticated;

create table if not exists cartografia.usuarios (
  id uuid primary key default gen_random_uuid(),
  nombre text not null,
  clave text not null,                       -- cifrada: ni tú ni nadie puede leerla
  rol text not null default 'miembro' check (rol in ('miembro', 'admin')),
  bloqueado boolean not null default false,
  creado timestamptz not null default now()
);
create unique index if not exists usuarios_nombre on cartografia.usuarios (lower(nombre));

create table if not exists cartografia.sesiones (
  ficha bytea primary key,
  usuario uuid not null references cartografia.usuarios on delete cascade,
  vence timestamptz not null
);

create table if not exists cartografia.intentos (
  tipo text not null, origen text not null, nombre text, cuando timestamptz not null default now()
);
create index if not exists intentos_cuando on cartografia.intentos (cuando);

create table if not exists cartografia.elementos (
  id uuid primary key,
  planeta text not null check (planeta in ('hipnos', 'tanatos')),
  tipo text not null check (tipo in ('pais', 'provincia', 'capital', 'ciudad', 'nombre')),
  nombre text not null default '',
  datos jsonb not null,
  autor uuid references cartografia.usuarios on delete set null,
  cambiado timestamptz not null default now()
);
create index if not exists elementos_planeta on cartografia.elementos (planeta);

create table if not exists cartografia.propuestas (
  id uuid primary key default gen_random_uuid(),
  planeta text not null check (planeta in ('hipnos', 'tanatos')),
  autor uuid not null references cartografia.usuarios on delete cascade,
  titulo text not null,
  nota text not null default '',
  contenido jsonb not null,
  estado text not null default 'pendiente' check (estado in ('pendiente', 'aprobada', 'descartada', 'retirada')),
  motivo text not null default '',
  creada timestamptz not null default now(),
  resuelta timestamptz
);
create index if not exists propuestas_estado on cartografia.propuestas (estado, creada);

create table if not exists cartografia.ajustes (clave text primary key, valor text not null);
insert into cartografia.ajustes values ('version-hipnos', '0'), ('version-tanatos', '0') on conflict do nothing;

alter table cartografia.usuarios enable row level security;
alter table cartografia.sesiones enable row level security;
alter table cartografia.intentos enable row level security;
alter table cartografia.elementos enable row level security;
alter table cartografia.propuestas enable row level security;
alter table cartografia.ajustes enable row level security;
revoke all on all tables in schema cartografia from public, anon, authenticated;

-- ---------- funciones internas ----------
create or replace function cartografia.origen() returns text language plpgsql stable set search_path = '' as $$
declare h json;
begin
  h := nullif(current_setting('request.headers', true), '')::json;
  return left(coalesce(h ->> 'cf-connecting-ip', split_part(h ->> 'x-forwarded-for', ',', 1), 'desconocido'), 60);
exception when others then return 'desconocido';
end $$;

create or replace function cartografia.quien(p_ficha text) returns cartografia.usuarios language plpgsql stable set search_path = '' as $$
declare u cartografia.usuarios;
begin
  select x.* into u from cartografia.sesiones s join cartografia.usuarios x on x.id = s.usuario
    where s.ficha = extensions.digest(coalesce(p_ficha, ''), 'sha256') and s.vence > now();
  if u.id is null then raise exception 'Tu sesión venció. Vuelve a entrar.' using errcode = 'P0001'; end if;
  if u.bloqueado then raise exception 'Tu cuenta está bloqueada.' using errcode = 'P0001'; end if;
  return u;
end $$;

create or replace function cartografia.exige_admin(p_ficha text) returns cartografia.usuarios language plpgsql stable set search_path = '' as $$
declare u cartografia.usuarios;
begin
  u := cartografia.quien(p_ficha);
  if u.rol <> 'admin' then raise exception 'Solo el administrador puede hacer esto.' using errcode = 'P0001'; end if;
  return u;
end $$;

create or replace function cartografia.abre_sesion(p_usuario uuid) returns text language plpgsql set search_path = '' as $$
declare f text := encode(extensions.gen_random_bytes(32), 'hex');
begin
  delete from cartografia.sesiones where vence < now();
  insert into cartografia.sesiones values (extensions.digest(f, 'sha256'), p_usuario, now() + interval '60 days');
  return f;
end $$;

create or replace function cartografia.perfil(u cartografia.usuarios) returns jsonb language sql stable set search_path = '' as $$
  select jsonb_build_object('id', u.id, 'nombre', u.nombre, 'rol', u.rol,
    'pendientes', case when u.rol = 'admin' then (select count(*) from cartografia.propuestas where estado = 'pendiente')
                       else (select count(*) from cartografia.propuestas where estado = 'pendiente' and autor = u.id) end) $$;

create or replace function cartografia.revisa_clave(p_clave text) returns void language plpgsql immutable set search_path = '' as $$
begin
  if p_clave is null or char_length(p_clave) < 8 then raise exception 'La contraseña tiene que tener al menos 8 caracteres.' using errcode = 'P0001'; end if;
  if octet_length(p_clave) > 72 then raise exception 'La contraseña es demasiado larga.' using errcode = 'P0001'; end if;
end $$;

-- revisa una lista de cosas para el mapa y la devuelve limpia
create or replace function cartografia.revisa(p_lista jsonb, p_tipos text[], p_max int) returns jsonb language plpgsql immutable set search_path = '' as $$
declare e jsonb; sale jsonb := '[]'; ids uuid[] := '{}'; i uuid;
begin
  if p_lista is null or jsonb_typeof(p_lista) <> 'array' then raise exception 'El envío no se entiende.' using errcode = 'P0001'; end if;
  if jsonb_array_length(p_lista) > p_max then raise exception 'Son demasiadas cosas en un solo envío.' using errcode = 'P0001'; end if;
  for e in select * from jsonb_array_elements(p_lista) loop
    if jsonb_typeof(e) <> 'object' or not (coalesce(e ->> 'tipo', '') = any (p_tipos)) then raise exception 'No puedes poner eso en el mapa.' using errcode = 'P0001'; end if;
    begin i := (e ->> 'id')::uuid; exception when others then i := null; end;
    if i is null or i = any (ids) then raise exception 'El envío no se entiende.' using errcode = 'P0001'; end if;
    ids := ids || i;
    if char_length(coalesce(e ->> 'nombre', '')) > 80 then raise exception 'Hay un nombre demasiado largo.' using errcode = 'P0001'; end if;
    if jsonb_typeof(e -> 'datos') is distinct from 'object' or octet_length((e -> 'datos')::text) > 600000 then raise exception 'Hay un dibujo demasiado grande.' using errcode = 'P0001'; end if;
    sale := sale || jsonb_build_array(jsonb_strip_nulls(jsonb_build_object('id', i, 'tipo', e ->> 'tipo', 'nombre', btrim(coalesce(e ->> 'nombre', '')), 'datos', e -> 'datos',
      'borra', case when (e ->> 'borra') = 'true' then true end)));
  end loop;
  return sale;
end $$;

create or replace function cartografia.sube_version(p_planeta text) returns text language sql set search_path = '' as $$
  update cartografia.ajustes set valor = (valor::bigint + 1)::text where clave = 'version-' || p_planeta returning valor $$;

create or replace function cartografia.pon(p_planeta text, p_lista jsonb, p_autor uuid) returns void language sql set search_path = '' as $$
  insert into cartografia.elementos (id, planeta, tipo, nombre, datos, autor)
    select (e ->> 'id')::uuid, p_planeta, e ->> 'tipo', e ->> 'nombre', e -> 'datos', p_autor from jsonb_array_elements(p_lista) e where not coalesce((e ->> 'borra')::boolean, false)
  on conflict (id) do update set tipo = excluded.tipo, nombre = excluded.nombre, datos = excluded.datos, cambiado = now()
    where cartografia.elementos.planeta = excluded.planeta $$;

revoke all on all functions in schema cartografia from public, anon, authenticated;

-- ---------- lo único que la web puede llamar ----------
create or replace function public.carto_registrar(p_nombre text, p_clave text) returns jsonb language plpgsql security definer set search_path = '' as $$
declare n text := btrim(regexp_replace(coalesce(p_nombre, ''), '\s+', ' ', 'g')); u cartografia.usuarios; o text := cartografia.origen();
begin
  if n !~ '^[[:alnum:]áéíóúüñÁÉÍÓÚÜÑ][[:alnum:]áéíóúüñÁÉÍÓÚÜÑ ._-]{1,22}[[:alnum:]áéíóúüñÁÉÍÓÚÜÑ._-]$' then raise exception 'El nombre va de 3 a 24 caracteres: letras, números, espacios, punto o guion.' using errcode = 'P0001'; end if;
  perform cartografia.revisa_clave(p_clave);
  delete from cartografia.intentos where cuando < now() - interval '1 day';
  if (select count(*) from cartografia.intentos where tipo = 'alta' and origen = o and cuando > now() - interval '1 hour') >= 6
     or (select count(*) from cartografia.intentos where tipo = 'alta') >= 400 then raise exception 'Se crearon demasiadas cuentas hoy. Prueba más tarde.' using errcode = 'P0001'; end if;
  insert into cartografia.intentos (tipo, origen) values ('alta', o);
  begin
    insert into cartografia.usuarios (nombre, clave) values (n, extensions.crypt(p_clave, extensions.gen_salt('bf', 10))) returning * into u;
  exception when unique_violation then raise exception 'Ese nombre ya está en uso.' using errcode = 'P0001';
  end;
  return jsonb_build_object('ficha', cartografia.abre_sesion(u.id), 'yo', cartografia.perfil(u));
end $$;

-- Devuelve el error como dato (no como excepción) para que el intento fallido quede anotado.
create or replace function public.carto_entrar(p_nombre text, p_clave text) returns jsonb language plpgsql security definer set search_path = '' as $$
declare n text := lower(btrim(regexp_replace(coalesce(p_nombre, ''), '\s+', ' ', 'g'))); u cartografia.usuarios; o text := cartografia.origen();
begin
  if (select count(*) from cartografia.intentos where tipo = 'fallo' and origen = o and nombre = n and cuando > now() - interval '15 minutes') >= 8
     or (select count(*) from cartografia.intentos where tipo = 'fallo' and origen = o and cuando > now() - interval '15 minutes') >= 40
     or (select count(*) from cartografia.intentos where tipo = 'fallo' and nombre = n and cuando > now() - interval '1 hour') >= 100 then
    return jsonb_build_object('error', 'Demasiados intentos. Espera 15 minutos.'); end if;
  select * into u from cartografia.usuarios where lower(nombre) = n;
  -- la cuenta se hace igual aunque el nombre no exista, para no revelar quién tiene cuenta
  if extensions.crypt(left(coalesce(p_clave, ''), 200), coalesce(u.clave, '$2a$10$7EqJtq98hPqEX7fNZaFWoOhi5BWX4Z3qB1n8k9QzO5Qb1cJ6h7n1u')) is distinct from u.clave then
    insert into cartografia.intentos (tipo, origen, nombre) values ('fallo', o, left(n, 40));
    return jsonb_build_object('error', 'El nombre o la contraseña no coinciden.'); end if;
  if u.bloqueado then return jsonb_build_object('error', 'Tu cuenta está bloqueada.'); end if;
  return jsonb_build_object('ficha', cartografia.abre_sesion(u.id), 'yo', cartografia.perfil(u));
end $$;

create or replace function public.carto_salir(p_ficha text) returns void language sql security definer set search_path = '' as $$
  delete from cartografia.sesiones where ficha = extensions.digest(coalesce(p_ficha, ''), 'sha256') $$;

create or replace function public.carto_yo(p_ficha text) returns jsonb language plpgsql stable security definer set search_path = '' as $$
begin return cartografia.perfil(cartografia.quien(p_ficha)); end $$;

create or replace function public.carto_cambiar_clave(p_ficha text, p_vieja text, p_nueva text) returns jsonb language plpgsql security definer set search_path = '' as $$
declare u cartografia.usuarios := cartografia.quien(p_ficha);
begin
  perform cartografia.revisa_clave(p_nueva);
  if (select count(*) from cartografia.intentos where tipo = 'fallo' and nombre = lower(u.nombre) and origen = cartografia.origen() and cuando > now() - interval '15 minutes') >= 8 then return jsonb_build_object('error', 'Demasiados intentos. Espera 15 minutos.'); end if;
  if extensions.crypt(left(coalesce(p_vieja, ''), 200), u.clave) <> u.clave then
    insert into cartografia.intentos values ('fallo', cartografia.origen(), lower(u.nombre)); return jsonb_build_object('error', 'La contraseña actual no es esa.'); end if;
  update cartografia.usuarios set clave = extensions.crypt(p_nueva, extensions.gen_salt('bf', 10)) where id = u.id;
  delete from cartografia.sesiones where usuario = u.id and ficha <> extensions.digest(p_ficha, 'sha256');
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.carto_codigo(p_ficha text, p_codigo text) returns jsonb language plpgsql security definer set search_path = '' as $$
declare u cartografia.usuarios := cartografia.quien(p_ficha); c text;
begin
  if (select count(*) from cartografia.intentos where tipo = 'codigo' and cuando > now() - interval '1 hour') >= 20 then return jsonb_build_object('error', 'Demasiados intentos. Espera una hora.'); end if;
  select valor into c from cartografia.ajustes where clave = 'codigo';
  if c is null or encode(extensions.digest(upper(btrim(coalesce(p_codigo, ''))), 'sha256'), 'hex') <> c then
    insert into cartografia.intentos values ('codigo', cartografia.origen(), lower(u.nombre)); return jsonb_build_object('error', 'Ese código no es válido o ya se usó.'); end if;
  delete from cartografia.ajustes where clave = 'codigo';
  update cartografia.usuarios set rol = 'admin' where id = u.id returning * into u;
  return cartografia.perfil(u);
end $$;

create or replace function public.carto_mapa(p_planeta text, p_version text default null) returns jsonb language plpgsql stable security definer set search_path = '' as $$
declare v text;
begin
  select valor into v from cartografia.ajustes where clave = 'version-' || p_planeta;
  if v is null then raise exception 'Ese planeta no existe.' using errcode = 'P0001'; end if;
  if v = p_version then return jsonb_build_object('version', v, 'igual', true); end if;
  return jsonb_build_object('version', v, 'elementos', (select coalesce(jsonb_agg(jsonb_build_object('id', id, 'tipo', tipo, 'nombre', nombre, 'datos', datos, 'autor', autor) order by cambiado, id), '[]') from cartografia.elementos where planeta = p_planeta));
end $$;

create or replace function public.carto_guardar(p_ficha text, p_planeta text, p_pon jsonb, p_quita uuid[]) returns jsonb language plpgsql security definer set search_path = '' as $$
declare u cartografia.usuarios := cartografia.exige_admin(p_ficha);
begin
  if p_planeta not in ('hipnos', 'tanatos') then raise exception 'Ese planeta no existe.' using errcode = 'P0001'; end if;
  perform cartografia.pon(p_planeta, cartografia.revisa(p_pon, array['pais', 'provincia', 'capital', 'ciudad', 'nombre'], 5000), u.id);
  delete from cartografia.elementos where planeta = p_planeta and id = any (coalesce(p_quita, '{}'));
  return jsonb_build_object('version', cartografia.sube_version(p_planeta));
end $$;

create or replace function public.carto_proponer(p_ficha text, p_planeta text, p_titulo text, p_nota text, p_contenido jsonb) returns jsonb language plpgsql security definer set search_path = '' as $$
declare u cartografia.usuarios := cartografia.quien(p_ficha); l jsonb; i uuid;
begin
  if p_planeta not in ('hipnos', 'tanatos') then raise exception 'Ese planeta no existe.' using errcode = 'P0001'; end if;
  l := cartografia.revisa(p_contenido, array['provincia', 'ciudad', 'nombre'], 300);
  if jsonb_array_length(l) = 0 then raise exception 'La propuesta está vacía.' using errcode = 'P0001'; end if;
  if octet_length(l::text) > 1500000 then raise exception 'La propuesta es demasiado grande. Envíala en partes.' using errcode = 'P0001'; end if;
  if char_length(btrim(coalesce(p_titulo, ''))) not between 1 and 80 then raise exception 'Ponle un título de hasta 80 letras.' using errcode = 'P0001'; end if;
  -- un miembro solo puede proponer cambios sobre lo que él mismo hizo
  if exists (select 1 from jsonb_array_elements(l) e join cartografia.elementos m on m.id = (e ->> 'id')::uuid where m.autor is distinct from u.id or m.planeta <> p_planeta) then raise exception 'Solo puedes cambiar lo que hiciste tú.' using errcode = 'P0001'; end if;
  if (select count(*) from cartografia.propuestas where autor = u.id and estado = 'pendiente') >= 10 then raise exception 'Ya tienes 10 propuestas esperando. Espera a que las revisen.' using errcode = 'P0001'; end if;
  if (select count(*) from cartografia.propuestas where autor = u.id and creada > now() - interval '1 day') >= 40 then raise exception 'Enviaste muchas propuestas hoy. Sigue mañana.' using errcode = 'P0001'; end if;
  insert into cartografia.propuestas (planeta, autor, titulo, nota, contenido) values (p_planeta, u.id, btrim(p_titulo), left(btrim(coalesce(p_nota, '')), 600), l) returning id into i;
  return jsonb_build_object('id', i);
end $$;

create or replace function public.carto_mis(p_ficha text) returns jsonb language plpgsql stable security definer set search_path = '' as $$
declare u cartografia.usuarios := cartografia.quien(p_ficha);
begin
  return (select coalesce(jsonb_agg(to_jsonb(q) order by q.creada desc), '[]') from (select id, planeta, titulo, nota, contenido, estado, motivo, creada from cartografia.propuestas where autor = u.id and estado <> 'retirada' order by creada desc limit 30) q);
end $$;

create or replace function public.carto_retirar(p_ficha text, p_id uuid) returns void language plpgsql security definer set search_path = '' as $$
declare u cartografia.usuarios := cartografia.quien(p_ficha);
begin
  update cartografia.propuestas set estado = 'retirada', resuelta = now() where id = p_id and autor = u.id and estado = 'pendiente';
  if not found then raise exception 'Esa propuesta ya fue revisada.' using errcode = 'P0001'; end if;
end $$;

create or replace function public.carto_pendientes(p_ficha text) returns jsonb language plpgsql stable security definer set search_path = '' as $$
begin
  perform cartografia.exige_admin(p_ficha);
  return (select coalesce(jsonb_agg(to_jsonb(q) order by q.creada), '[]') from (select p.id, p.planeta, p.titulo, p.nota, p.contenido, p.creada, x.nombre as autor from cartografia.propuestas p join cartografia.usuarios x on x.id = p.autor where p.estado = 'pendiente' order by p.creada limit 40) q);
end $$;

create or replace function public.carto_resolver(p_ficha text, p_id uuid, p_aprobar boolean, p_contenido jsonb, p_motivo text) returns jsonb language plpgsql security definer set search_path = '' as $$
declare a cartografia.usuarios := cartografia.exige_admin(p_ficha); p cartografia.propuestas; l jsonb;
begin
  select * into p from cartografia.propuestas where id = p_id for update;
  if p.id is null or p.estado <> 'pendiente' then raise exception 'Esa propuesta ya fue revisada o retirada.' using errcode = 'P0001'; end if;
  if not coalesce(p_aprobar, false) then
    update cartografia.propuestas set estado = 'descartada', motivo = left(btrim(coalesce(p_motivo, '')), 400), resuelta = now() where id = p_id;
    return jsonb_build_object('ok', true); end if;
  l := cartografia.revisa(coalesce(p_contenido, p.contenido), array['pais', 'provincia', 'capital', 'ciudad', 'nombre'], 600);
  perform cartografia.pon(p.planeta, l, p.autor);
  delete from cartografia.elementos m using jsonb_array_elements(l) e where m.id = (e ->> 'id')::uuid and m.planeta = p.planeta and coalesce((e ->> 'borra')::boolean, false);
  update cartografia.propuestas set estado = 'aprobada', contenido = l, motivo = left(btrim(coalesce(p_motivo, '')), 400), resuelta = now() where id = p_id;
  return jsonb_build_object('ok', true, 'version', cartografia.sube_version(p.planeta));
end $$;

create or replace function public.carto_usuarios(p_ficha text) returns jsonb language plpgsql stable security definer set search_path = '' as $$
begin
  perform cartografia.exige_admin(p_ficha);
  return (select coalesce(jsonb_agg(jsonb_build_object('id', id, 'nombre', nombre, 'rol', rol, 'bloqueado', bloqueado, 'creado', creado) order by lower(nombre)), '[]') from cartografia.usuarios);
end $$;

create or replace function public.carto_usuario(p_ficha text, p_id uuid, p_accion text) returns jsonb language plpgsql security definer set search_path = '' as $$
declare a cartografia.usuarios := cartografia.exige_admin(p_ficha); u cartografia.usuarios; c text;
begin
  select * into u from cartografia.usuarios where id = p_id for update;
  if u.id is null then raise exception 'Esa cuenta no existe.' using errcode = 'P0001'; end if;
  if u.rol = 'admin' then raise exception 'No se puede hacer eso con un administrador.' using errcode = 'P0001'; end if;
  if p_accion in ('bloquear', 'desbloquear') then
    update cartografia.usuarios set bloqueado = (p_accion = 'bloquear') where id = p_id;
    if p_accion = 'bloquear' then delete from cartografia.sesiones where usuario = p_id; end if;
    return jsonb_build_object('ok', true);
  elsif p_accion = 'clave' then
    c := encode(extensions.gen_random_bytes(5), 'hex');
    update cartografia.usuarios set clave = extensions.crypt(c, extensions.gen_salt('bf', 10)) where id = p_id;
    delete from cartografia.sesiones where usuario = p_id;
    return jsonb_build_object('clave', c);
  end if;
  raise exception 'No se entiende el pedido.' using errcode = 'P0001';
end $$;

do $$ declare f record; begin
  for f in select p.oid::regprocedure as s from pg_proc p join pg_namespace n on n.oid = p.pronamespace where n.nspname = 'public' and p.proname like 'carto\_%' loop
    execute format('revoke all on function %s from public', f.s); execute format('grant execute on function %s to anon, authenticated', f.s);
  end loop;
end $$;

-- código de administrador: sirve una sola vez
with n as (select upper(encode(extensions.gen_random_bytes(8), 'hex')) as c),
     g as (insert into cartografia.ajustes select 'codigo', encode(extensions.digest(substr(c, 1, 4) || '-' || substr(c, 5, 4) || '-' || substr(c, 9, 4) || '-' || substr(c, 13, 4), 'sha256'), 'hex') from n
           on conflict (clave) do update set valor = excluded.valor returning 1)
select substr(c, 1, 4) || '-' || substr(c, 5, 4) || '-' || substr(c, 9, 4) || '-' || substr(c, 13, 4) as "Tu código de administrador" from n, g;
