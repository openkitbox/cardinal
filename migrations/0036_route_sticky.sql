-- Per-route session affinity switch. Every existing route keeps the forced
-- affinity it had before the column existed (true); an admin can switch it off
-- per route, and a route with it off never reads, promotes, records or clears
-- a sticky pin.
ALTER TABLE public.gateway_routes
    ADD COLUMN IF NOT EXISTS sticky boolean NOT NULL DEFAULT true;
