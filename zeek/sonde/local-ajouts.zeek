# --- Lab OT-SOC ---
# Journaux en JSON, pour l'envoi vers Elastic et Wazuh
@load policy/tuning/json-logs
# Inventaire des maitres et esclaves Modbus (known_modbus.log)
@load policy/protocols/modbus/known-masters-slaves
# Paquets zkg : ICSNPP-Modbus (modbus_detailed.log)
@load packages
# Regles de detection du lab : zeek/ot-modbus-*.zeek, copies dans site/ot-soc/
@load ./ot-soc/ot-modbus-lab
