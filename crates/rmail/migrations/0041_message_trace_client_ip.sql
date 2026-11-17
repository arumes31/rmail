-- SMTP client address of inbound messages, for the admin dashboard's top
-- client addresses. NULL for submission, delivery and older rows. The
-- existing table grants (SELECT, INSERT for rmail_app) cover the new column.
ALTER TABLE rmail.message_trace ADD COLUMN client_ip inet;
