-- UID fixo da conta SSH de cada dispositivo, alocado pelo Manager numa faixa da config.
-- O SQLite não aceita UNIQUE em ADD COLUMN: a unicidade vem do índice, que admite vários
-- NULL (dispositivos sem conta, ou anteriores a esta migration até a reconciliação).

ALTER TABLE devices ADD COLUMN ssh_uid INTEGER
  CHECK (ssh_uid IS NULL OR (ssh_uid > 0 AND ssh_account IS NOT NULL));
CREATE UNIQUE INDEX devices_ssh_uid ON devices (ssh_uid);
