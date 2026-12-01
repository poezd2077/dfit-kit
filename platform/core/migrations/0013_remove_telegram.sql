-- По решению владельца Telegram отменён: для входа используются коды TOTP.
DROP TRIGGER telegram_notification ON notifications;
DROP TRIGGER telegram_request ON requests;
DROP TRIGGER telegram_finding ON findings;
DROP TRIGGER telegram_mentions ON indicator_osint;
DROP FUNCTION queue_telegram_event();
DROP TABLE telegram_outbox;
DROP TABLE telegram_links;
