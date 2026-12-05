-- Enable Sandbox Agent Chat for all existing and future organizations by
-- default. Global administrators can still explicitly disable agent_chat for
-- an individual organization via /admin.
ALTER TABLE public.organizations
    ALTER COLUMN agent_chat SET DEFAULT true;

UPDATE public.organizations
SET agent_chat = true
WHERE agent_chat = false;
