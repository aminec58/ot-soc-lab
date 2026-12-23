##! Valeurs du lab pour ot-modbus-detect.zeek : adresses de docs/architecture.md,
##! signatures de docs/baseline.md. C'est ce fichier que local.zeek doit charger.

@load ./ot-modbus-detect

redef OTModbus::masters = { 10.50.10.20 };
redef OTModbus::engineering_hosts = { 10.50.10.1 };
redef OTModbus::read_signatures = {
	[$fc=1, $start=0, $qty=4],
	[$fc=3, $start=0, $qty=5],
	[$fc=3, $start=1024, $qty=4],
};
