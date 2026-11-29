CREATE TABLE orders (
  id     SERIAL PRIMARY KEY,
  owner  TEXT NOT NULL,
  item   TEXT NOT NULL,
  amount NUMERIC(10,2) NOT NULL
);
INSERT INTO orders (owner, item, amount) VALUES
  ('alice','Laptop',1200),
  ('alice','Mouse',25),
  ('bob','Phone',800),
  ('bob','Headset',90),
  ('carol','Monitor',300);
