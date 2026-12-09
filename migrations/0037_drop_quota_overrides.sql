-- 0037_drop_quota_overrides.sql
-- 删除每账号配额人工锚点列。它只承载 monthly_reset_day：月度窗口的 UTC 重置日
-- （1-28），用来给"厂商不报周期"的读数补一个重置时刻。
--
-- 手工周期从此不再是数据来源：Command Code 的周期由厂商的
-- /v1/billing/subscriptions 的 currentPeriodStart/End 直接给出，月度窗口只在
-- 双边界齐全时生成；其余厂商照厂商自己的读数，缺 resets_at 的窗口就不参与
-- Smart 排名，而不是被一个人填的日子推断出一个假的重置。
ALTER TABLE public.gateway_provider_keys DROP COLUMN IF EXISTS quota_overrides;
