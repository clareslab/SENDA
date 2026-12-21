-- SENDA: suporte a lembretes independentes de manhã e à noite.
-- Execute esta migração uma única vez no banco D1 senda-reminders.

ALTER TABLE reminders
ADD COLUMN morning_enabled INTEGER NOT NULL DEFAULT 0;

ALTER TABLE reminders
ADD COLUMN evening_enabled INTEGER NOT NULL DEFAULT 0;

-- Preserva a preferência anterior de cada usuário.
UPDATE reminders
SET
  morning_enabled = CASE WHEN reminder_time = '08:30' THEN 1 ELSE 0 END,
  evening_enabled = CASE WHEN reminder_time = '20:30' THEN 1 ELSE 0 END;
