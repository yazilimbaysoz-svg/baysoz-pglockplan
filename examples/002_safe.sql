-- Zero-downtime expand/contract migration for baysoz-pglockplan
-- Baysöz Labs <baysozlabs@proton.me>
--+pglockplan: transaction=off
SET lock_timeout = '2s';
SET statement_timeout = '15min';
SET idle_in_transaction_session_timeout = '10s';

ALTER TABLE public.orders ADD COLUMN audit_token uuid;

ALTER TABLE public.orders ADD CONSTRAINT chk_orders_status_not_null
  CHECK (status IS NOT NULL) NOT VALID;

CREATE INDEX CONCURRENTLY idx_orders_created_at ON public.orders (created_at);

UPDATE public.orders SET audit_token = gen_random_uuid() WHERE audit_token IS NULL;

SELECT c.relname, i.indisvalid
FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid
WHERE NOT i.indisvalid;

ALTER TABLE public.orders VALIDATE CONSTRAINT chk_orders_status_not_null;

--+pglockplan: phase=contract --+pglockplan: approved_destructive=true
ALTER TABLE public.orders DROP COLUMN notes;
