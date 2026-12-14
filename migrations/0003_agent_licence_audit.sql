-- 0003 — the builtin audit accepts the agent platform's tenant licence caller.
ALTER TABLE public.mcp_tool_call_audit
    DROP CONSTRAINT mcp_tool_call_audit_principal_kind_check;
ALTER TABLE public.mcp_tool_call_audit
    ADD CONSTRAINT mcp_tool_call_audit_principal_kind_check
    CHECK (principal_kind = ANY (ARRAY[
        'carebus_licence'::text,
        'keycloak_service'::text,
        'tenant_author'::text,
        'agent_licence'::text
    ]));
