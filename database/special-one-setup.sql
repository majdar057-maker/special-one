-- Special One: run this once in the NEW project, not XO or Makoolat al-Sham.
-- Keep online orders off until pricing, staff and the customer-to-cashier flow are confirmed.
begin;

create schema if not exists so_private;
revoke all on schema so_private from public, anon, authenticated;
grant usage on schema so_private to authenticated;

create table public.so_staff (
 user_id uuid primary key references auth.users(id) on delete cascade,
 role text not null check(role in ('admin','cashier','driver')),
 enabled boolean not null default true
);
create table public.so_settings (
 id integer primary key check(id=1),
 accepting boolean not null default false,
 delivery_fee bigint not null default 0 check(delivery_fee between 0 and 10000000),
 logo_path text check(logo_path is null or logo_path ~ '^brand/[0-9a-f-]+[.][a-z]+$')
);
insert into public.so_settings(id) values(1);
create table public.so_products (
 id text primary key check(id ~ '^[0-9a-z-]{1,60}$'),
 name text not null check(char_length(name) between 1 and 150),
 category text not null check(char_length(category) between 1 and 100),
 description text not null default '' check(char_length(description)<=1000),
 allergens text not null default '' check(char_length(allergens)<=500),
 art text not null default 'cocktail' check(art in ('mango','cocktail','avocado','orange','strawberry','salad','waffle','qashtouta','offer')),
 image_path text check(image_path is null or image_path ~ '^products/[0-9a-f-]+[.][a-z]+$'),
 enabled boolean not null default false
);
create table public.so_variants (
 product_id text not null references public.so_products(id) on delete cascade,
 label text not null check(char_length(label) between 1 and 80),
 price bigint not null check(price between 1 and 100000000),
 position integer not null default 0 check(position between 0 and 100),
 primary key(product_id,label)
);
create table public.so_orders (
 id uuid primary key default gen_random_uuid(),
 request_key uuid not null,
 customer_id uuid not null references auth.users(id),
 created_at timestamptz not null default now(), updated_at timestamptz not null default now(),
 kind text not null check(kind in ('pickup','delivery')),
 stage text not null default 'new' check(stage in ('new','preparing','ready','assigned','done','canceled')),
 customer_name text not null check(char_length(customer_name) between 1 and 100),
 phone text not null check(phone ~ '^[+]?[0-9]{7,16}$'),
 address text not null check(char_length(address)<=500 and (kind='pickup' or address<>'')),
 notes text not null check(char_length(notes)<=500),
 driver_id uuid references auth.users(id),
 items jsonb not null check(jsonb_typeof(items)='array' and jsonb_array_length(items)>0),
 subtotal bigint not null check(subtotal>=0),
 fee bigint not null check(fee>=0),
 total bigint generated always as (subtotal+fee) stored,
 unique(customer_id,request_key)
);
create index so_orders_customer_created on public.so_orders(customer_id,created_at desc);
create index so_orders_driver_created on public.so_orders(driver_id,created_at desc) where driver_id is not null;
create index so_orders_queue on public.so_orders(stage,created_at desc);
alter table public.so_staff enable row level security;
alter table public.so_settings enable row level security;
alter table public.so_products enable row level security;
alter table public.so_variants enable row level security;
alter table public.so_orders enable row level security;

create function so_private.staff_role() returns text language sql stable security definer set search_path='' as $$
 select s.role from public.so_staff s where s.user_id=(select auth.uid()) and s.enabled
$$;
revoke all on function so_private.staff_role() from public,anon,authenticated;
grant execute on function so_private.staff_role() to authenticated;
create function public.so_my_role() returns text language sql stable security invoker set search_path='' as $$
 select so_private.staff_role()
$$;
revoke all on function public.so_my_role() from public,anon,authenticated;
grant execute on function public.so_my_role() to authenticated;

revoke all on public.so_staff,public.so_settings,public.so_products,public.so_variants,public.so_orders from public,anon,authenticated;
grant select on public.so_settings,public.so_products,public.so_variants to anon,authenticated;
grant update on public.so_settings to authenticated;
grant insert,update,delete on public.so_products,public.so_variants to authenticated;
grant select on public.so_staff,public.so_orders to authenticated;

create policy settings_read on public.so_settings for select to anon,authenticated using(true);
create policy settings_admin on public.so_settings for update to authenticated using((select so_private.staff_role())='admin') with check((select so_private.staff_role())='admin');
create policy product_read on public.so_products for select to anon,authenticated using(enabled);
create policy product_admin on public.so_products for all to authenticated using((select so_private.staff_role())='admin') with check((select so_private.staff_role())='admin');
create policy variants_read on public.so_variants for select to anon,authenticated using(exists(select 1 from public.so_products p where p.id=product_id and p.enabled));
create policy variants_admin on public.so_variants for all to authenticated using((select so_private.staff_role())='admin') with check((select so_private.staff_role())='admin');
create policy staff_admin_read on public.so_staff for select to authenticated using((select so_private.staff_role())='admin');
create policy order_read on public.so_orders for select to authenticated using(
 customer_id=(select auth.uid()) or (select so_private.staff_role()) in ('admin','cashier') or
 ((select so_private.staff_role())='driver' and driver_id=(select auth.uid()))
);

-- Staff cannot grant themselves privileges. The first admin must be bootstrapped by the project owner.
create function so_private.set_staff(p_user uuid,p_role text,p_enabled boolean) returns void language plpgsql security definer set search_path='' as $$
begin
 if auth.uid() is null or so_private.staff_role() is distinct from 'admin' then raise exception 'not_authorized'; end if;
 if p_user = auth.uid() then raise exception 'cannot_change_own_role'; end if;
 if p_role is null or p_role not in ('admin','cashier','driver') or p_enabled is null then raise exception 'invalid_role'; end if;
 if not exists(select 1 from auth.users where id=p_user and not coalesce(is_anonymous,false) and email_confirmed_at is not null) then raise exception 'verified_staff_account_required'; end if;
 insert into public.so_staff(user_id,role,enabled) values(p_user,p_role,p_enabled)
 on conflict (user_id) do update set role=excluded.role, enabled=excluded.enabled;
end $$;
create function public.so_set_staff(p_user uuid,p_role text,p_enabled boolean) returns void language sql security invoker set search_path='' as $$
 select so_private.set_staff(p_user,p_role,p_enabled)
$$;

create function so_private.place_order(p_key uuid,p_kind text,p_name text,p_phone text,p_address text,p_notes text,p_lines jsonb)
returns uuid language plpgsql security definer set search_path='' as $$
declare uid uuid:=auth.uid(); oid uuid; line record; built jsonb:='[]'; cost bigint:=0; row_total bigint; vprice bigint; vname text; fee bigint;
begin
 if uid is null then raise exception 'session_required'; end if;
 if p_key is null then raise exception 'invalid_request_key'; end if;
 perform pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(uid::text,0));
 select id into oid from public.so_orders where customer_id=uid and request_key=p_key;
 if found then return oid; end if;
 if p_kind is null or p_kind not in ('pickup','delivery') then raise exception 'invalid_order_type'; end if;
 select case when p_kind='delivery' then delivery_fee else 0 end into fee from public.so_settings where id=1 and accepting;
 if not found then raise exception 'shop_closed'; end if;
 if p_lines is null or jsonb_typeof(p_lines)<>'array' then raise exception 'invalid_items'; end if;
 if jsonb_array_length(p_lines) not between 1 and 40 or octet_length(p_lines::text)>24000 then raise exception 'invalid_items'; end if;
 if (select count(*) from public.so_orders where customer_id=uid and created_at>now()-interval '10 minutes')>=4 then raise exception 'order_rate_limit'; end if;
 for line in select * from jsonb_to_recordset(p_lines) as x(product_id text,variant text,qty integer,note text)
 loop
  if line.qty is null or line.qty not between 1 and 99 or char_length(coalesce(line.note,''))>250 then raise exception 'invalid_quantity_or_note'; end if;
  select v.price,p.name into vprice,vname
  from public.so_variants v join public.so_products p on p.id=v.product_id
  where p.id=line.product_id and v.label=line.variant and p.enabled;
  if not found then raise exception 'product_unavailable'; end if;
  row_total:=vprice*line.qty; cost:=cost+row_total;
  built:=built||jsonb_build_array(jsonb_build_object('name',vname,'variant',line.variant,'qty',line.qty,'price',vprice,'note',coalesce(line.note,'')));
 end loop;
 insert into public.so_orders(request_key,customer_id,kind,customer_name,phone,address,notes,items,subtotal,fee)
 values(p_key,uid,p_kind,btrim(p_name),btrim(p_phone),case when p_kind='pickup' then '' else btrim(coalesce(p_address,'')) end,btrim(coalesce(p_notes,'')),built,cost,fee)
 returning id into oid;
 return oid;
end $$;
create function public.so_place_order(p_key uuid,p_kind text,p_name text,p_phone text,p_address text,p_notes text,p_lines jsonb)
returns uuid language sql security invoker set search_path='' as $$
 select so_private.place_order(p_key,p_kind,p_name,p_phone,p_address,p_notes,p_lines)
$$;

-- The ready pool returns no personal data before a driver claims a delivery.
create function so_private.ready_pool() returns table(id uuid,created_at timestamptz,total bigint) language plpgsql stable security definer set search_path='' as $$
begin
 if auth.uid() is null or coalesce(so_private.staff_role(),'') not in ('admin','driver') then raise exception 'not_authorized'; end if;
 return query select o.id,o.created_at,o.total from public.so_orders o where o.kind='delivery' and o.stage='ready' and o.driver_id is null order by o.created_at limit 80;
end $$;
create function public.so_ready_pool() returns table(id uuid,created_at timestamptz,total bigint) language sql stable security invoker set search_path='' as $$
 select * from so_private.ready_pool()
$$;

create function so_private.advance_order(p_id uuid,p_stage text,p_driver uuid) returns void language plpgsql security definer set search_path='' as $$
declare uid uuid:=auth.uid(); r text:=so_private.staff_role(); o public.so_orders%rowtype; target uuid;
begin
 if uid is null or r is null then raise exception 'not_authorized'; end if;
 select * into o from public.so_orders where id=p_id for update;
 if not found then raise exception 'not_authorized'; end if;
 if p_stage='assigned' and o.kind='delivery' and o.stage='ready' and r in ('driver','admin') then
  target:=case when r='driver' then uid else p_driver end;
  if target is null or not exists(select 1 from public.so_staff where user_id=target and role='driver' and enabled) then raise exception 'active_driver_required'; end if;
 elsif r in ('admin','cashier') and ((o.stage='new' and p_stage='preparing') or (o.stage='preparing' and p_stage='ready') or (o.kind='pickup' and o.stage='ready' and p_stage='done') or (o.stage in ('new','preparing','ready') and p_stage='canceled')) then
  target:=o.driver_id;
 elsif p_stage='done' and o.stage='assigned' and (r='admin' or (r='driver' and o.driver_id=uid)) then
  target:=o.driver_id;
 elsif p_stage='canceled' and o.stage='assigned' and r='admin' then
  target:=o.driver_id;
 else raise exception 'transition_not_allowed';
 end if;
 update public.so_orders set stage=p_stage,driver_id=target,updated_at=now() where id=p_id;
end $$;
create function public.so_advance_order(p_id uuid,p_stage text,p_driver uuid default null) returns void language sql security invoker set search_path='' as $$
 select so_private.advance_order(p_id,p_stage,p_driver)
$$;

revoke all on function so_private.set_staff(uuid,text,boolean),so_private.place_order(uuid,text,text,text,text,text,jsonb),so_private.ready_pool(),so_private.advance_order(uuid,text,uuid),public.so_set_staff(uuid,text,boolean),public.so_place_order(uuid,text,text,text,text,text,jsonb),public.so_ready_pool(),public.so_advance_order(uuid,text,uuid) from public,anon,authenticated;
grant execute on function so_private.set_staff(uuid,text,boolean),so_private.place_order(uuid,text,text,text,text,text,jsonb),so_private.ready_pool(),so_private.advance_order(uuid,text,uuid),public.so_set_staff(uuid,text,boolean),public.so_place_order(uuid,text,text,text,text,text,jsonb),public.so_ready_pool(),public.so_advance_order(uuid,text,uuid) to authenticated;

insert into storage.buckets(id,name,public,file_size_limit,allowed_mime_types)
values('special-one-public-images','special-one-public-images',true,null,
array['image/jpeg','image/png','image/webp','image/gif','image/avif','image/bmp','image/x-icon','image/vnd.microsoft.icon','image/heic','image/heif','image/tiff']);
create policy so_images_admin_read on storage.objects for select to authenticated
using(bucket_id='special-one-public-images' and (select so_private.staff_role())='admin');
create policy so_images_admin_insert on storage.objects for insert to authenticated
with check(bucket_id='special-one-public-images' and (select so_private.staff_role())='admin' and name ~ '^(brand|products)/[0-9a-f-]+[.][a-z]+$');
create policy so_images_admin_delete on storage.objects for delete to authenticated
using(bucket_id='special-one-public-images' and (select so_private.staff_role())='admin');

create function public.so_save_product(p_product jsonb,p_variants jsonb) returns void language plpgsql security invoker set search_path='' as $$
declare item text:=p_product->>'id';
begin
 if auth.uid() is null or so_private.staff_role() is distinct from 'admin' then raise exception 'not_authorized'; end if;
 if jsonb_typeof(p_variants)<>'array' or jsonb_array_length(p_variants) not between 1 and 25 then raise exception 'invalid_variants'; end if;
 insert into public.so_products(id,name,category,description,allergens,enabled,image_path,art)
 values(item,p_product->>'name',p_product->>'category',coalesce(p_product->>'description',''),coalesce(p_product->>'allergens',''),(p_product->>'enabled')::boolean,p_product->>'image_path',p_product->>'art')
 on conflict(id) do update set name=excluded.name,category=excluded.category,description=excluded.description,allergens=excluded.allergens,enabled=excluded.enabled,image_path=excluded.image_path,art=excluded.art;
 delete from public.so_variants where product_id=item;
 insert into public.so_variants(product_id,label,price,position)
 select item,t.data->>'label',(t.data->>'price')::bigint,(t.n-1)::integer from jsonb_array_elements(p_variants) with ordinality as t(data,n);
end $$;
revoke all on function public.so_save_product(jsonb,jsonb) from public,anon,authenticated;
grant execute on function public.so_save_product(jsonb,jsonb) to authenticated;

-- Catalog copied from the supplied HTML. Confirm direct-sale prices before opening.
-- Orders, debts, contacts and accounts from the input are not imported.

insert into public.so_products(id,name,category,description,allergens,art) values
('m1','مانجو طبيعي فريش','عصائر طبيعية','مانجو طبيعي 100%، ثلج نقي، سكر حسب الرغبة','','mango'),
('m2','كوكتيل سبيشل وان','عصائر طبيعية','طبقات مانجو، فراولة، أفوكادو، قشطة، عسل ومكسرات','مكسرات، ألبان','cocktail'),
('m3','أفوكادو بالعسل والقشطة','عصائر طبيعية','أفوكادو طازج، حليب، قشطة بلدية، عسل طبيعي، فستق','مكسرات، ألبان','avocado'),
('m4','برتقال فريش معصور','عصائر طبيعية','برتقال بلدي طازج معصور لحظة الطلب','','orange'),
('m5','فراولة بالحليب والكريمة','عصائر طبيعية','فراولة طازجة، حليب بارد، كريمة خفق','ألبان','strawberry'),
('m6','سلطة فواكه سبيشل','سلطات الفواكه','مانجو، فراولة، موز، كيوي، تفاح، عصير مانجو طبيعي','','salad'),
('m7','سلطة فواكه بالقشطة والعسل','سلطات الفواكه','فواكه موسمية طازجة، قشطة بلدية، عسل، مكسرات وبوظة','مكسرات، ألبان','salad'),
('m8','غوفر نوتيلا وفريز','غوفر ووافل','عجينة غوفر ساخنة مقرمشة، شوكولا نوتيلا غنية، فريز وبندق','مكسرات، ألبان','waffle'),
('m9','وافل لوتس وفواكه','غوفر ووافل','وافل بلجيكي، زبدة وبسكويت لوتس، موز وفراولة طازجة','ألبان','waffle'),
('m10','إمبراطور سبيشل وان','القشاطي والإمبراطور','طبقات كوكتيل فاخر، بوظة عربية، قشطة، فواكه ومكسرات','مكسرات، ألبان','qashtouta'),
('m11','قشاطي فواكه ومكسرات','القشاطي والإمبراطور','قشطة بلدية غنية، فواكه طازجة، عسل طبيعي وفستق حلبي','مكسرات، ألبان','qashtouta'),
('o1','عرض الثنائي المنعش 🥭','العروض','2 كوكتيل سبيشل وان كبير + غوفر نوتيلا عادي','','offer'),
('o2','عرض العائلة - عبوة 1 لتر 🍊','العروض','عبوة 1 لتر مانجو طبيعي + سلطة فواكه سبيشل عائلي','','mango')
on conflict (id) do nothing;
insert into public.so_variants(product_id,label,price,position) values
('m1','صغير',12000,0),
('m1','وسط',16000,1),
('m1','كبير',20000,2),
('m1','عبوة 1 لتر',42000,3),
('m2','صغير',18000,0),
('m2','وسط',24000,1),
('m2','كبير',30000,2),
('m2','عبوة 1 لتر',65000,3),
('m3','صغير',20000,0),
('m3','وسط',26000,1),
('m3','كبير',32000,2),
('m3','عبوة 1 لتر',70000,3),
('m4','صغير',9000,0),
('m4','وسط',12000,1),
('m4','كبير',15000,2),
('m4','عبوة 1 لتر',32000,3),
('m5','صغير',13000,0),
('m5','وسط',17000,1),
('m5','كبير',22000,2),
('m5','عبوة 1 لتر',46000,3),
('m6','عادي',22000,0),
('m6','وسط',28000,1),
('m6','عائلي',55000,2),
('m7','عادي',28000,0),
('m7','وسط',36000,1),
('m7','عائلي',68000,2),
('m8','عادي',24000,0),
('m8','وسط',30000,1),
('m8','دبل',42000,2),
('m9','عادي',26000,0),
('m9','وسط',32000,1),
('m9','دبل',45000,2),
('m10','عادي',32000,0),
('m10','وسط',40000,1),
('m10','عائلي',75000,2),
('m11','عادي',26000,0),
('m11','وسط',34000,1),
('m11','عائلي',65000,2),
('o1','عرض',69000,0),
('o2','عرض',82000,0)
on conflict (product_id,label) do nothing;

commit;
-- Then, in Supabase Auth > Users, create and confirm a staff account.
-- To bootstrap the first admin, run the three lines below separately (remove -- and use their real Auth UID):
-- insert into public.so_staff(user_id,role,enabled)
-- values ('REPLACE_WITH_AUTH_USER_UUID', 'admin', true)
-- on conflict (user_id) do update set role=excluded.role, enabled=excluded.enabled;
-- Enable Anonymous Sign-Ins in the new project's Auth settings for customer checkout.
-- For public launch, configure the Auth CAPTCHA/Turnstile site and server keys.
-- Copy only the project URL and publishable key into all three HTML files.
-- Review catalog prices and visibility, then test checkout before turning on real orders.

-- Only for the new, dedicated Special One Supabase project. Do not apply to XO or Makoolat al-Sham.
begin;
create schema so_guest_private;
revoke all on schema so_guest_private from public, anon, authenticated;
grant usage on schema so_guest_private to anon,authenticated;
create table so_guest_private.catalog(id text primary key,name text not null, description text not null, allergens text not null, art text not null,sizes jsonb not null);
create table so_guest_private.staff_link(role text primary key check(role in ('cashier','delivery')),hash bytea not null,expires_at timestamptz not null);
create table so_guest_private.orders(
 id uuid primary key,owner uuid not null,created_at timestamptz not null default now(),stage text not null default 'new'
 check(stage in ('new','preparing','ready','assigned','done','canceled')),lines jsonb not null,amount bigint not null
);
create index on so_guest_private.orders(created_at);
create index on so_guest_private.orders(owner,created_at);
revoke all on all tables in schema so_guest_private from public, anon, authenticated;
alter table so_guest_private.catalog enable row level security;
alter table so_guest_private.staff_link enable row level security;
alter table so_guest_private.orders enable row level security;
insert into so_guest_private.catalog(id,name,description,allergens,art,sizes) values
('m1','مانجو طبيعي فريش','مانجو طبيعي 100%، ثلج نقي، سكر حسب الرغبة','','mango','{"صغير": 12000, "وسط": 16000, "كبير": 20000, "عبوة 1 لتر": 42000}'::jsonb),
('m2','كوكتيل سبيشل وان','طبقات مانجو، فراولة، أفوكادو، قشطة، عسل ومكسرات','مكسرات، ألبان','cocktail','{"صغير": 18000, "وسط": 24000, "كبير": 30000, "عبوة 1 لتر": 65000}'::jsonb),
('m3','أفوكادو بالعسل والقشطة','أفوكادو طازج، حليب، قشطة بلدية، عسل طبيعي، فستق','مكسرات، ألبان','avocado','{"صغير": 20000, "وسط": 26000, "كبير": 32000, "عبوة 1 لتر": 70000}'::jsonb),
('m4','برتقال فريش معصور','برتقال بلدي طازج معصور لحظة الطلب','','orange','{"صغير": 9000, "وسط": 12000, "كبير": 15000, "عبوة 1 لتر": 32000}'::jsonb),
('m5','فراولة بالحليب والكريمة','فراولة طازجة، حليب بارد، كريمة خفق','ألبان','strawberry','{"صغير": 13000, "وسط": 17000, "كبير": 22000, "عبوة 1 لتر": 46000}'::jsonb),
('m6','سلطة فواكه سبيشل','مانجو، فراولة، موز، كيوي، تفاح، عصير مانجو طبيعي','','salad','{"عادي": 22000, "وسط": 28000, "عائلي": 55000}'::jsonb),
('m7','سلطة فواكه بالقشطة والعسل','فواكه موسمية طازجة، قشطة بلدية، عسل، مكسرات وبوظة','مكسرات، ألبان','salad','{"عادي": 28000, "وسط": 36000, "عائلي": 68000}'::jsonb),
('m8','غوفر نوتيلا وفريز','عجينة غوفر ساخنة مقرمشة، شوكولا نوتيلا غنية، فريز وبندق','مكسرات، ألبان','waffle','{"عادي": 24000, "وسط": 30000, "دبل": 42000}'::jsonb),
('m9','وافل لوتس وفواكه','وافل بلجيكي، زبدة وبسكويت لوتس، موز وفراولة طازجة','ألبان','waffle','{"عادي": 26000, "وسط": 32000, "دبل": 45000}'::jsonb),
('m10','إمبراطور سبيشل وان','طبقات كوكتيل فاخر، بوظة عربية، قشطة، فواكه ومكسرات','مكسرات، ألبان','qashtouta','{"عادي": 32000, "وسط": 40000, "عائلي": 75000}'::jsonb),
('m11','قشاطي فواكه ومكسرات','قشطة بلدية غنية، فواكه طازجة، عسل طبيعي وفستق حلبي','مكسرات، ألبان','qashtouta','{"عادي": 26000, "وسط": 34000, "عائلي": 65000}'::jsonb),
('o1','عرض الثنائي المنعش 🥭','2 كوكتيل سبيشل وان كبير + غوفر نوتيلا عادي','','offer','{"عرض": 69000}'::jsonb),
('o2','عرض العائلة - عبوة 1 لتر 🍊','عبوة 1 لتر مانجو طبيعي + سلطة فواكه سبيشل عائلي','','mango','{"عرض": 82000}'::jsonb);
create function so_guest_private.exchange(p_op text,p_role text,p_token text,p_owner uuid,p_payload jsonb)
returns jsonb language plpgsql security definer set search_path='' as $$
declare item record; order_id uuid; current_stage text; next_stage text; built jsonb:='[]'; cost bigint:=0; unit bigint; label text; description text; allergens text; art text; photo text; result jsonb;
begin
 if p_role is null or p_role not in ('customer','cashier','delivery') or p_owner is null then raise insufficient_privilege; end if;
 if p_role<>'customer' and not exists(
  select 1 from so_guest_private.staff_link as l where l.role=p_role and l.expires_at>now() and p_token~'^[a-zA-Z0-9_-]{32,100}$'
  and l.hash=sha256(convert_to(p_token,'UTF8'))
 ) then raise insufficient_privilege; end if;
 if p_op='list' then
  select coalesce(jsonb_agg(x.row order by x.t desc),'[]'::jsonb) into result from (
   select jsonb_build_object('id',o.id,'stage',o.stage,'when',extract(epoch from o.created_at)*1000,'lines',o.lines,'sum',o.amount) as row,o.created_at as t
   from so_guest_private.orders o where o.created_at>now()-interval '24 hours'
   and ((p_role='customer' and o.owner=p_owner) or p_role='cashier' or (p_role='delivery' and o.stage in ('ready','assigned','done')))
   order by o.created_at desc limit 80
  ) x;
  return result;
 end if;
 if p_payload is null or jsonb_typeof(p_payload)<>'object' or octet_length(p_payload::text)>10000 then raise exception 'invalid_payload';end if;
 order_id:=(p_payload->>'id')::uuid;
 if order_id is null then raise exception 'invalid_id';end if;
 if p_op='place' and p_role='customer' then
  perform pg_advisory_xact_lock(hashtextextended('so_guest_order_write',0));
  if exists(select 1 from so_guest_private.orders o where o.id=order_id and o.owner=p_owner) then return to_jsonb(order_id);end if;
  if (select count(*) from so_guest_private.orders where created_at>now()-interval '24 hours')>=150
   or (select count(*) from so_guest_private.orders where owner=p_owner and created_at>now()-interval '10 minutes')>=5 then raise exception 'demo_quota';end if;
  if p_payload->'lines' is null or jsonb_typeof(p_payload->'lines')<>'array' then raise exception 'invalid_lines';end if;
  if jsonb_array_length(p_payload->'lines') not between 1 and 25 then raise exception 'invalid_lines';end if;
  for item in select * from jsonb_to_recordset(p_payload->'lines') as x(id text,size text,qty integer)
  loop
   if item.qty is null or item.qty not between 1 and 99 then raise exception 'invalid_quantity';end if;
   select c.name,(c.sizes->>item.size)::bigint,coalesce(p.description,c.description),coalesce(p.allergens,c.allergens),coalesce(p.art,c.art),p.image_path
   into label,unit,description,allergens,art,photo from so_guest_private.catalog c
   left join public.so_products p on p.id=c.id and p.enabled where c.id=item.id;
   if unit is null then raise exception 'unknown_product';end if;
   cost:=cost+unit*item.qty;
   built:=built||jsonb_build_array(jsonb_build_object('id',item.id,'name',label,'size',item.size,'qty',item.qty,'price',unit,'description',description,'allergens',allergens,'art',art,'image_path',photo));
  end loop;
  delete from so_guest_private.orders where created_at<now()-interval '2 days';
  insert into so_guest_private.orders(id,owner,lines,amount) values(order_id,p_owner,built,cost);
  return to_jsonb(order_id);
 elsif p_op='advance' and p_role in ('cashier','delivery') then
  next_stage:=p_payload->>'to';
  select stage into current_stage from so_guest_private.orders where id=order_id and created_at>now()-interval '24 hours' for update;
  if current_stage is null or next_stage is null or not (
    (p_role='cashier' and ((current_stage='new' and next_stage in ('preparing','canceled')) or (current_stage='preparing' and next_stage in ('ready','canceled')) or (current_stage='ready' and next_stage='canceled')))
    or (p_role='delivery' and ((current_stage='ready' and next_stage='assigned') or (current_stage='assigned' and next_stage='done')))
   ) then raise exception 'transition_not_allowed';end if;
  update so_guest_private.orders set stage=next_stage where id=order_id;
  return 'true'::jsonb;
 end if;
 raise insufficient_privilege;
end $$;
create function public.so_guest_exchange(p_op text,p_role text,p_token text,p_owner uuid,p_payload jsonb)
returns jsonb language sql security invoker set search_path='' as $$
select so_guest_private.exchange(p_op,p_role,p_token,p_owner,p_payload)
$$;
revoke all on function so_guest_private.exchange(text,text,text,uuid,jsonb),public.so_guest_exchange(text,text,text,uuid,jsonb) from public,anon,authenticated;
grant execute on function so_guest_private.exchange(text,text,text,uuid,jsonb),public.so_guest_exchange(text,text,text,uuid,jsonb) to anon,authenticated;
commit;
-- For cross-device training:
-- Generate unique random private tokens per role, store only their hashes and expirations, and share only with staff.
-- INSERT INTO so_guest_private.staff_link(role,hash,expires_at)
-- VALUES ('cashier',sha256(convert_to('REPLACE_WITH_RANDOM_PRIVATE_TOKEN','UTF8')),now()+interval '30 days');
-- Do the same for delivery with a different token. Open the appropriate URL with #demo=TOKEN privately.
-- Do not put private tokens in GitHub or the HTML files. Do not put real customer information in this demo.
