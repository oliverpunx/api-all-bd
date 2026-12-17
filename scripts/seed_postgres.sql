-- Datos de ejemplo para scripts/smoke_postgres.py (ejecutar como superusuario en la BD "shop")
CREATE SCHEMA ventas;
CREATE TABLE ventas.clientes (id serial PRIMARY KEY, nombre text NOT NULL, pais char(2));
CREATE TABLE ventas.facturas (id serial PRIMARY KEY, cliente_id int REFERENCES ventas.clientes(id),
                              total numeric(16,2), fecha date);
CREATE TABLE ventas."Secretos" (id int, dato text);
INSERT INTO ventas.clientes (nombre,pais) VALUES ('Acme','EC'),('Globex','PE'),('Initech','EC');
INSERT INTO ventas.facturas (cliente_id,total,fecha) VALUES (1,100.50,'2026-01-10'),(1,250,'2026-02-11'),
       (2,80,'2026-03-01'),(3,1234567890123.45,'2026-03-05');
CREATE VIEW ventas.v_totales AS SELECT c.nombre, sum(f.total) total
       FROM ventas.clientes c JOIN ventas.facturas f ON f.cliente_id=c.id GROUP BY c.nombre;
-- Usuario de sólo lectura (cambie la contraseña)
CREATE ROLE api_ro LOGIN PASSWORD 'CAMBIAR';
GRANT USAGE ON SCHEMA ventas TO api_ro;
GRANT SELECT ON ALL TABLES IN SCHEMA ventas TO api_ro;
