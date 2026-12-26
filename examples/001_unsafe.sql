-- Adversarial migration fixture for baysoz-pglockplan
-- Baysöz Labs <baysozlabs@proton.me>
SET lock_timeout = 0;
SET statement_timeout = 0;

CREATE INDEX idx_orders_status ON public.orders (status);

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_orders_status ON public.orders (status);

ALTER TABLE public.orders ADD COLUMN audit_token uuid DEFAULT gen_random_uuid();

ALTER TABLE public.orders ALTER COLUMN total_cents TYPE numeric(14,2);

ALTER TABLE public.orders ALTER COLUMN status SET NOT NULL;

ALTER TABLE public.orders ADD CONSTRAINT fk_orders_customer
  FOREIGN KEY (customer_id) REFERENCES public.customers (id);

ALTER TABLE public.orders DROP COLUMN notes;
