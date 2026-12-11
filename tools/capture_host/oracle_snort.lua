---------------------------------------------------------------------------
-- Minimal snort3 config for the reference-alert corpus oracle run.
-- Purpose: deterministic alert generation against tools/capture_host/corpus.
---------------------------------------------------------------------------

HOME_NET = '10.0.0.0/8'
EXTERNAL_NET = 'any'

include 'snort_defaults.lua'

-- inspection: the minimum needed for the corpus triggers
stream = { }
stream_ip = { }
stream_tcp = { }
stream_udp = { }
stream_icmp = { }

normalizer = { }
http_inspect = { }
dce_smb = { }

---------------------------------------------------------------------------
-- bindings (wizard + binder, required for inspector auto-bind)
---------------------------------------------------------------------------
wizard = default_wizard
binder =
{
    { use = { type = 'wizard' } }
}

---------------------------------------------------------------------------
-- detection: our corpus rules + builtin decoder alerts
---------------------------------------------------------------------------
references = default_references
classifications = default_classifications

ips =
{
    enable_builtin_rules = true,
    variables = default_variables,
    rules = { [[
alert tcp any any -> $HOME_NET 20:49 (flags:S; msg:"TCP SYN scan detected"; sid:1000001; rev:1;)
alert tcp any any -> any 80 (content:"..%2f"; msg:"HTTP URI traversal"; sid:1000002; rev:1;)
alert udp any any -> any 137 (msg:"NetBIOS name service traffic"; sid:1000003; rev:1;)
    ]] },
}

---------------------------------------------------------------------------
-- outputs: fast alert log (the format diff_alerts.py parses)
---------------------------------------------------------------------------
alert_fast = { file = true }