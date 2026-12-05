-- Узкий поиск по хосту и его префиксу без перебора графа в памяти.
CREATE INDEX indicators_agent_host ON indicators ((lower(regexp_replace(split_part(split_part(regexp_replace(value,'^[A-Za-z]+://',''), '/',1),':',1),'^www\.',''))) text_pattern_ops) WHERE type IN ('domain','url');
