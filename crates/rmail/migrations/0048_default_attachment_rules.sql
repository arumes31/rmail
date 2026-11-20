-- Default inbound attachment policy: executable, script, disk-image and
-- macro Office attachments are quarantined, HTML attachments (HTML
-- smuggling) go to Junk. Seeded only while no mail rule exists, so admins who
-- already manage rules keep exactly their set; the rows are ordinary rules
-- and can be edited or deleted. One JSON array per line (the unit test in
-- mail_rules.rs parses them).
INSERT INTO rmail.mail_rules (name, priority, applies_to, conditions, actions)
SELECT v.name, v.priority, 'inbound', v.conditions::jsonb, v.actions::jsonb
FROM (VALUES
    ('Quarantine risky attachments', 10,
     '[{"type":"attachment_extension","extensions":["exe","scr","com","pif","bat","cmd","js","jse","vbs","vbe","wsf","hta","lnk","iso","img","jar","msi","docm","xlsm","pptm","xlsb","dotm","xltm","xlam","ppam","ppsm","sldm","ps1","dll","chm","cpl","reg","jnlp","msc","wsh","vhd","vhdx","one","xll","appx","msix","url","scf","rdp","iqy","slk","wsc","sct","psm1","cab"]}]',
     '[{"type":"quarantine"}]'),
    ('HTML attachments to Junk', 20,
     '[{"type":"attachment_extension","extensions":["html","htm","xhtml","mht","mhtml","svg"]}]',
     '[{"type":"junk"}]')
) AS v(name, priority, conditions, actions)
WHERE NOT EXISTS (SELECT 1 FROM rmail.mail_rules);
