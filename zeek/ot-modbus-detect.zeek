##! Détection d'écarts Modbus/TCP sur une cellule OT en lecture seule.
##!
##! BROUILLON : testé sur du trafic synthétique (tests/test_zeek_detect.py) et une
##! cellule simulée (tests/scenarios). Rejeu sur le trafic réel à refaire.
##!
##! Chaque règle porte le « pourquoi » de sa détection. Référence des identifiants
##! D01 à D16 : docs/dossier-detection-v4.md.
##!
##! Les valeurs du lab sont dans ot-modbus-lab.zeek. Sans elles, la liste des
##! maîtres autorisés est vide et tout client Modbus est signalé.

@load base/protocols/modbus
@load base/protocols/ssl
@load base/frameworks/notice

module OTModbus;

export {
	redef enum Notice::Type += {
		## D01, D03a : écriture touchant au moins une consigne.
		Write_Setpoint,
		## D01, D04 : écriture sur une adresse réécrite à chaque cycle automate.
		Write_Cyclic,
		## D01, D04b : écriture ailleurs, ou sans adresse exploitable (FC21).
		Write_Unmapped,
		## D03b : valeur ou combinaison de consignes dangereuse pour le procédé.
		Unsafe_Setpoint,
		## Écritures répétées dans une fenêtre courte.
		Write_Burst,
		## D02 : requête FC1 plus tôt que la période de l'IHM.
		Polling_Too_Early,
		## D02 : l'IHM n'interroge plus l'automate.
		Polling_Silence,
		## D05a : unit ID autre que celui de l'automate.
		Invalid_Unit_ID,
		## D05b : plusieurs unit ID essayés par la même source.
		Unit_ID_Scan,
		## D06 : client Modbus hors liste blanche.
		Unauthorized_Master,
		## D07 : lecture par FC2 ou FC4, jamais utilisés ici.
		Unexpected_Read_Function,
		## D09 : diagnostic, identification ou code fonction inconnu.
		Recon_Function,
		## D08a : lecture d'adresses que la station n'utilise pas.
		Out_Of_Map_Read,
		## Lecture d'adresses utilisées, mais jamais demandée sous cette forme.
		Unknown_Read_Signature,
		## D08b : beaucoup de lectures différentes par la même source.
		Read_Scan,
		## D08b : rafale de réponses d'exception.
		Exception_Scan,
		## D11 : débit de requêtes très supérieur au polling.
		Request_Flood,
		## D15 : trame que l'analyseur Modbus ne sait pas décoder.
		Malformed_Frame,
		## D13 : session TLS vers l'API de l'automate depuis le poste d'ingénierie.
		Engineering_Access,
		## D13 : connexion depuis une autre machine, même sans session établie.
		Engineering_Access_Unknown_Host,
		## D13 : beaucoup de connexions vers l'API par la même source.
		Engineering_Burst,
		## D14a : le compteur de vie de l'automate n'avance plus.
		Heartbeat_Frozen,
		## D14b : le compteur de vie est reparti en arrière.
		PLC_Restarted,
		## D17 : la pompe redémarre plus vite que le procédé ne le permet.
		Pump_Short_Cycling,
		## D02 : l'IHM interroge l'automate, mais durablement trop lentement.
		Polling_Too_Slow,
		## D18 : le niveau de la cuve ne bouge plus alors que le programme tourne.
		Level_Frozen
	};

	## Une lecture attendue : code fonction, adresse de départ, quantité.
	type Signature: record {
		fc: count;
		start: count;
		qty: count;
	};

	# --- Baseline (valeurs du lab : ot-modbus-lab.zeek) -----------------------

	option masters: set[addr] = {};
	option engineering_hosts: set[addr] = {};
	option engineering_port: port = 8443/tcp;
	option unit_id: count = 1;
	option read_signatures: set[Signature] = {};

	# --- Carte Modbus ---------------------------------------------------------

	## Adresses utilisées, réécrites par l'automate à chaque cycle.
	option coil_max: count = 3;
	option measure_max: count = 4;
	## Consignes persistantes, dans l'ordre sp_bas, sp_haut, sp_tb, sp_th.
	option setpoint_first: count = 1024;
	option setpoint_value_max: count = 1000;
	option level_reg: count = 0;
	option heartbeat_reg: count = 4;
	option pump_starts_reg: count = 2;
	## Le compteur repasse à 0 après cette valeur.
	option heartbeat_max_value: count = 9999;

	# --- Seuils (calculs : docs/dossier-detection-v4.md) ------------------------

	option fc1_period: interval = 1sec;
	## Près de 3 fois le plus grand écart mesuré en 23 h de trafic normal (17,3 ms).
	option fc1_tolerance: interval = 50msec;
	## Ne pas descendre sous 3 s : un saut d'horloge du PC hôte a déjà donné 2,74 s.
	option silence_max: interval = 3sec;
	option heartbeat_max: interval = 5sec;
	## Ralentissement : autant d'intervalles de suite au-dessus de la période, plus la marge.
	## En 23 h, chaque fenêtre de 20 s contient au moins un intervalle sous 0,9998 s.
	option slow_margin: interval = 10msec;
	option slow_count: count = 30;
	## En 23 h, le niveau bouge d'au moins 33 ‰ dans chaque fenêtre de 20 s.
	option level_frozen_max: interval = 25sec;
	## Écart le plus court entre deux démarrages : 121 s, sur 23 h de trafic normal.
	option pump_cycle_min: interval = 90sec;

	option burst_writes: count = 10;
	option burst_window: interval = 10sec;
	option unit_scan_ids: count = 3;
	option unit_scan_window: interval = 60sec;
	option read_scan_signatures: count = 8;
	option read_scan_window: interval = 60sec;
	option exception_count: count = 5;
	option exception_window: interval = 30sec;
	option flood_requests: count = 50;
	option flood_window: interval = 5sec;
	## Provisoire : nombre de connexions d'une session OpenPLC Editor pas encore mesuré.
	option engineering_connections: count = 20;
	option engineering_window: interval = 60sec;
}

# Pourquoi : par défaut, Zeek abandonne l'analyse d'une connexion à la première trame
# illisible. Un attaquant n'aurait qu'à envoyer une trame corrompue pour que ses
# écritures suivantes passent sans aucune notice. On garde donc l'analyseur actif.
redef DPD::ignore_violations += { Analyzer::ANALYZER_MODBUS };

type Polling: record {
	last: time;
	previous_gap: interval;
	watched: bool &default=F;
	slow: count &default=0;  # intervalles trop longs de suite
};

type Heartbeat: record {
	value: count;
	since: time;
	last_read: time;
};

## Démarrages de la pompe, comptés par l'automate.
type PumpStarts: record {
	value: count;
	last_read: time;
	## Heure du dernier démarrage. Absente tant qu'aucun n'a été vu en direct.
	since: time &optional;
};

type Level: record {
	value: count;
	since: time;
	last_read: time;
};

## Événements récents d'une source, pour une règle de comptage : clé -> dernière heure.
type Window: record {
	seen: table[string] of time;
	total: count &default=0;
};

redef record connection += {
	## Requêtes FC3 en attente de réponse : transaction ID -> adresse de départ.
	ot_fc3: table[count] of count &optional;
};

# Suivi par couple (maître, automate) : une variable globale mélangerait deux
# maîtres, et le trafic de l'un masquerait le silence de l'autre.
global polling: table[addr, addr] of Polling;
# Dernières valeurs lues, par automate.
global heartbeats: table[addr] of Heartbeat &read_expire=1day;
global pump_starts: table[addr] of PumpStarts &read_expire=1day;
global levels: table[addr] of Level &read_expire=1day;
global setpoints: table[addr, count] of count &read_expire=1day;

global windows: table[Notice::Type, addr] of Window &read_expire=5min;

global check_silence: event(master: addr, plc: addr);

function setpoint_last(): count
	{
	return setpoint_first + 3;
	}

function is_setpoint(reg: count): bool
	{
	return reg >= setpoint_first && reg <= setpoint_last();
	}

# --- Comptages sur fenêtre glissante -------------------------------------------------
#
# Pourquoi une fenêtre glissante : le module SumStats de Zeek compte par tranches
# fixes. Une rafale à cheval sur deux tranches est coupée en deux et peut passer sous
# le seuil. Ici, on regarde toujours les dernières secondes avant chaque événement.
#
# key : valeur à compter une seule fois (unit ID, lecture). Vide : tout compte.

function count_event(note: Notice::Type, src: addr, key: string, limit: count,
                     window: interval, text: string, attack: string)
	{
	if ( [note, src] !in windows )
		windows[note, src] = Window($seen=table());

	local w = windows[note, src];
	local now = network_time();
	local old: vector of string = vector();
	for ( k, t in w$seen )
		if ( now - t >= window )
			old += k;
	for ( i, k in old )
		delete w$seen[k];

	w$seen[key == "" ? cat(++w$total) : key] = now;
	if ( |w$seen| < limit )
		return;

	# Repart de zéro : la table reste petite, même pendant une inondation.
	w$seen = table();
	NOTICE([$note=note, $src=src,
	        $msg=fmt("%s par %s : au moins %d en moins de %.0f s", text, src, limit,
	                 interval_to_double(window)),
	        $sub=attack, $identifier=cat(src), $suppress_for=1min]);
	}

# --- D01, D03, D04 : écritures ------------------------------------------------
#
# Pourquoi : personne n'a le droit d'écrire dans cette station, IHM comprise. Une
# seule écriture suffit donc à prouver un écart, sans seuil ni apprentissage, et
# même si l'attaquant usurpe l'adresse de l'IHM. On lit la REQUÊTE : l'alerte ne
# dépend ni de la réponse de l'automate, ni d'une relecture par l'IHM.
#
# Une écriture = une notice, celle de la zone la plus critique touchée. S'y ajoute
# Unsafe_Setpoint si la valeur met le procédé en danger.

# Pourquoi : une valeur isolée peut rester dans 0..1000 et casser quand même la
# régulation, par exemple une consigne basse au-dessus de la consigne haute. On
# simule donc l'état après écriture, en bloc pour une écriture multiple.
function check_setpoints(c: connection, func: string, proposed: table[count] of count)
	{
	local plc = c$id$resp_h;
	local reasons: vector of string = vector();

	for ( reg, val in proposed )
		if ( val > setpoint_value_max )
			reasons += fmt("HR %d a %d, maximum %d", reg, val, setpoint_value_max);

	# Valeurs connues : lues chez l'automate, puis remplacées par les écritures vues.
	local sp: vector of count = vector();
	local complete = T;
	local i = 0;
	while ( i < 4 )
		{
		local r = setpoint_first + i;
		if ( r in proposed )
			sp[i] = proposed[r];
		else if ( [plc, r] in setpoints )
			sp[i] = setpoints[plc, r];
		else
			complete = F;
		++i;
		}

	if ( complete )
		{
		if ( sp[0] >= sp[1] )
			reasons += fmt("sp_bas %d >= sp_haut %d", sp[0], sp[1]);
		if ( sp[2] > sp[0] )
			reasons += fmt("sp_tb %d > sp_bas %d", sp[2], sp[0]);
		if ( sp[1] > sp[3] )
			reasons += fmt("sp_haut %d > sp_th %d", sp[1], sp[3]);
		}

	# La prochaine lecture de l'IHM corrige cet état si l'automate a refusé.
	for ( reg, val in proposed )
		setpoints[plc, reg] = val;

	if ( |reasons| > 0 )
		NOTICE([$note=Unsafe_Setpoint, $conn=c,
		        $msg=fmt("Consigne dangereuse (%s) : %s%s", func,
		                 join_string_vec(reasons, " ; "),
		                 complete ? "" : " (coherence non verifiee : consignes pas encore lues)"),
		        $sub="T0836,T0838",
		        $identifier=cat(c$id$orig_h, plc, join_string_vec(reasons, ";")),
		        $suppress_for=10sec]);
	}

function report_write(c: connection, func: string, target: string, start: count,
                      values: vector of count)
	{
	local on_coils = target == "coil";
	local cyclic = F;
	local unmapped = |values| == 0;
	local proposed: table[count] of count = table();
	local shown: vector of string = vector();

	for ( i, v in values )
		{
		local a = start + i;
		if ( i < 8 )
			shown += cat(v);
		if ( ! on_coils && is_setpoint(a) )
			proposed[a] = v;
		else if ( a <= (on_coils ? coil_max : measure_max) )
			cyclic = T;
		else
			unmapped = T;
		}
	if ( |values| > 8 )
		shown += "...";

	local zones: vector of string = vector();
	if ( |proposed| > 0 )
		zones += "consignes";
	if ( cyclic )
		zones += "cyclique";
	if ( unmapped )
		zones += "hors carte";

	local note = |proposed| > 0 ? Write_Setpoint : (cyclic ? Write_Cyclic : Write_Unmapped);
	local what = fmt("%s %d..%d = %s", target, start,
	                 start + (|values| > 0 ? |values| - 1 : 0), join_string_vec(shown, ","));

	NOTICE([$note=note, $conn=c,
	        $msg=fmt("Ecriture %s de %s vers %s : %s, zone %s", func, c$id$orig_h,
	                 c$id$resp_h, what, join_string_vec(zones, " + ")),
	        $sub=note == Write_Setpoint ? "T1692.001,T0836" :
	             (note == Write_Cyclic ? "T1692.001,T0806" : "T1692.001"),
	        # Deux adresses ou deux valeurs différentes ne se masquent pas.
	        $identifier=cat(c$id$orig_h, c$id$resp_h, func, what),
	        $suppress_for=10sec]);

	# Pourquoi : l'automate réécrit coils et mesures toutes les 100 ms. Pour tenir
	# un actionneur dans un état, il faut donc écrire en boucle : la rafale montre
	# une volonté d'agir sur le procédé, plus qu'un essai isolé.
	count_event(Write_Burst, c$id$orig_h, "", burst_writes, burst_window,
	            "Rafale d'ecritures Modbus", "T0806");

	if ( |proposed| > 0 )
		check_setpoints(c, func, proposed);
	}

event modbus_write_single_coil_request(c: connection, headers: ModbusHeaders,
                                       address: count, value: bool)
	{
	report_write(c, "FC5", "coil", address, vector(value ? 1 : 0));
	}

event modbus_write_multiple_coils_request(c: connection, headers: ModbusHeaders,
                                          start_address: count, coils: ModbusCoils)
	{
	local values: vector of count = vector();
	for ( i, v in coils )
		values[i] = v ? 1 : 0;
	report_write(c, "FC15", "coil", start_address, values);
	}

event modbus_write_single_register_request(c: connection, headers: ModbusHeaders,
                                           address: count, value: count)
	{
	report_write(c, "FC6", "HR", address, vector(value));
	}

event modbus_write_multiple_registers_request(c: connection, headers: ModbusHeaders,
                                              start_address: count, registers: ModbusRegisters)
	{
	report_write(c, "FC16", "HR", start_address, registers);
	}

event modbus_read_write_multiple_registers_request(c: connection, headers: ModbusHeaders,
                                                   read_start_address: count, read_quantity: count,
                                                   write_start_address: count,
                                                   write_registers: ModbusRegisters)
	{
	report_write(c, "FC23", "HR", write_start_address, write_registers);
	}

event modbus_mask_write_register_request(c: connection, headers: ModbusHeaders,
                                         address: count, and_mask: count, or_mask: count)
	{
	# La requête ne contient pas la valeur finale : elle dépend de la valeur actuelle,
	# prise à 0 si la sonde ne l'a pas encore lue.
	local current = [c$id$resp_h, address] in setpoints ? setpoints[c$id$resp_h, address] : 0;
	report_write(c, "FC22", "HR", address,
	             vector((current & and_mask) | (or_mask & (0xffff - (and_mask & 0xffff)))));
	}

event modbus_write_file_record_request(c: connection, headers: ModbusHeaders,
                                       byte_count: count, refs: ModbusFileReferences)
	{
	report_write(c, "FC21", "fichier", 0, vector());
	}

# --- D05, D06, D07, D09, D11 : en-tête de chaque requête ------------------------

event modbus_message(c: connection, headers: ModbusHeaders, is_orig: bool)
	{
	if ( ! is_orig )
		return;

	local src = c$id$orig_h;
	local dst = c$id$resp_h;
	local fc = headers$function_code;

	# Pourquoi : le polling fait environ 2 requêtes par seconde. Un débit bien plus
	# élevé vient d'un outil, et peut ralentir le serveur Modbus de l'automate.
	count_event(Request_Flood, src, "", flood_requests, flood_window,
	            "Requetes Modbus", "T0814");

	# Pourquoi : l'automate n'a qu'un seul maître, connu. Tout autre client est un
	# poste compromis ou un intrus. Limite : une adresse d'IHM usurpée passe cette
	# règle, d'où les règles d'écriture et de périodicité.
	if ( src !in masters )
		NOTICE([$note=Unauthorized_Master, $conn=c,
		        $msg=fmt("Maitre Modbus non autorise : %s vers %s (premier code vu : FC%d)",
		                 src, dst, fc),
		        $sub="T0848", $identifier=cat(src, dst), $suppress_for=5min]);

	# Pourquoi : l'automate ne sert que l'unit 1 et répond 0x0B aux autres. L'IHM ne
	# se trompe jamais d'unit : une autre valeur vient de quelqu'un qui cherche.
	if ( headers$uid != unit_id )
		{
		NOTICE([$note=Invalid_Unit_ID, $conn=c,
		        $msg=fmt("Unit ID %d demande par %s, attendu %d", headers$uid, src, unit_id),
		        $sub="T0846", $identifier=cat(src, dst, headers$uid), $suppress_for=1min]);
		count_event(Unit_ID_Scan, src, cat(headers$uid), unit_scan_ids, unit_scan_window,
		            "Unit ID differents essayes", "T0846");
		}

	# Pourquoi : liste blanche. La station n'utilise que FC1 et FC3 ; les écritures ont
	# leurs propres règles. Tout le reste, code inconnu compris, sert à découvrir
	# l'équipement. On compare les codes numériques : les noms changent selon l'outil.
	switch ( fc )
		{
		case 1, 3, 5, 6, 15, 16, 21, 22, 23:
			break;
		case 2, 4:
			NOTICE([$note=Unexpected_Read_Function, $conn=c,
			        $msg=fmt("Lecture FC%d par %s : fonction jamais utilisee ici", fc, src),
			        $sub="T0861", $identifier=cat(src, dst, fc), $suppress_for=1min]);
			break;
		default:
			NOTICE([$note=Recon_Function, $conn=c,
			        $msg=fmt("Code fonction %d (%s) envoye par %s", fc,
			                 Modbus::function_codes[fc], src),
			        $sub="T0888", $identifier=cat(src, dst, fc), $suppress_for=1min]);
			break;
		}
	}

# --- D08 : lectures -------------------------------------------------------------
#
# Pourquoi : l'IHM répète trois lectures identiques. Une lecture hors carte cherche
# ce que contient l'automate. Une lecture dans la carte mais sous une autre forme
# vient d'un autre logiciel, même depuis l'adresse de l'IHM. On juge la requête :
# l'automate peut répondre des zéros au lieu d'une exception.

function check_read(c: connection, fc: count, start: count, qty: count, in_map: bool)
	{
	local src = c$id$orig_h;
	count_event(Read_Scan, src, cat(fc, "/", start, "/", qty), read_scan_signatures,
	            read_scan_window, "Lectures differentes", "T0861");

	if ( Signature($fc=fc, $start=start, $qty=qty) in read_signatures )
		return;

	NOTICE([$note=in_map ? Unknown_Read_Signature : Out_Of_Map_Read, $conn=c,
	        $msg=fmt("Lecture FC%d adresse %d quantite %d par %s : %s", fc, start, qty, src,
	                 in_map ? "forme inconnue de la baseline" : "hors de la carte utilisee"),
	        $sub="T0861", $identifier=cat(src, c$id$resp_h, fc, start, qty),
	        $suppress_for=1min]);
	}

event modbus_read_holding_registers_request(c: connection, headers: ModbusHeaders,
                                            start_address: count, quantity: count)
	{
	local last = start_address + quantity;  # exclu
	check_read(c, 3, start_address, quantity,
	           quantity > 0 && (last <= measure_max + 1 ||
	                            (start_address >= setpoint_first && last <= setpoint_last() + 1)));

	# La réponse ne rappelle pas l'adresse : on la retrouve par le transaction ID.
	if ( ! c?$ot_fc3 )
		c$ot_fc3 = table();
	c$ot_fc3[headers$tid] = start_address;
	}

# --- D02 : périodicité ------------------------------------------------------------
#
# Pourquoi : l'IHM lit les coils toutes les 1,000 s, à quelques millisecondes près.
# Une requête en trop trahit un second logiciel derrière la même adresse. Un silence
# veut dire que l'opérateur ne voit plus le procédé : IHM arrêtée, réseau coupé ou
# paquets détournés.

event check_silence(master: addr, plc: addr)
	{
	local p = polling[master, plc];
	local elapsed = network_time() - p$last;

	if ( elapsed < silence_max )
		{
		schedule silence_max - elapsed { check_silence(master, plc) };
		return;
		}

	p$watched = F;  # reprise à la prochaine requête FC1
	NOTICE([$note=Polling_Silence, $src=master, $dst=plc,
	        $msg=fmt("Plus de polling FC1 de %s vers %s depuis %.1f s", master, plc,
	                 interval_to_double(elapsed)),
	        $sub="T0815", $identifier=cat(master, plc), $suppress_for=10sec]);
	}

event modbus_read_coils_request(c: connection, headers: ModbusHeaders,
                                start_address: count, quantity: count)
	{
	check_read(c, 1, start_address, quantity,
	           quantity > 0 && start_address + quantity <= coil_max + 1);

	local src = c$id$orig_h;
	local dst = c$id$resp_h;
	if ( src !in masters )
		return;

	local now = network_time();
	if ( [src, dst] !in polling )
		polling[src, dst] = Polling($last=now, $previous_gap=fc1_period);
	else
		{
		local p = polling[src, dst];
		local gap = now - p$last;

		# Après un retard de moins d'une période, l'IHM rattrape son échéance :
		# l'intervalle suivant est court, mais la somme des deux reste normale.
		if ( gap < fc1_period - fc1_tolerance &&
		     gap + p$previous_gap < 2 * fc1_period - fc1_tolerance )
			NOTICE([$note=Polling_Too_Early, $conn=c,
			        $msg=fmt("Requete FC1 de %s apres %.3f s au lieu de %.3f s", src,
			                 interval_to_double(gap), interval_to_double(fc1_period)),
			        $sub="T0830,T0802", $identifier=cat(src, dst), $suppress_for=10sec]);

		# Pourquoi compter des intervalles de suite : un retard isolé ou un saut d'horloge
		# n'en allonge qu'un. Une IHM surchargée, ou un cycle de plus d'une seconde, les
		# allonge tous. Un relais rapide ne se voit pas ici : l'échéance de l'IHM est fixe,
		# quelques millisecondes de plus par échange ne changent pas son rythme.
		p$slow = gap > fc1_period + slow_margin && gap < silence_max ? p$slow + 1 : 0;
		if ( p$slow >= slow_count )
			{
			p$slow = 0;
			NOTICE([$note=Polling_Too_Slow, $conn=c,
			        $msg=fmt("IHM %s ralentie : %d intervalles FC1 de suite au-dessus de %.3f s, le dernier de %.3f s",
			                 src, slow_count, interval_to_double(fc1_period + slow_margin),
			                 interval_to_double(gap)),
			        $sub="T0815", $identifier=cat(src, dst), $suppress_for=10min]);
			}

		p$previous_gap = gap;
		p$last = now;
		}

	if ( ! polling[src, dst]$watched )
		{
		polling[src, dst]$watched = T;
		schedule silence_max { check_silence(src, dst) };
		}
	}

# --- D14a : compteur de vie, et consignes de référence ------------------------------
#
# Pourquoi : HR 4 augmente de 1 par seconde tant que le programme tourne. S'il
# n'avance plus alors que l'automate répond encore, le programme est arrêté et les
# valeurs affichées par l'IHM sont figées. On mesure une durée, pas un nombre de
# lectures : un client qui lit très vite ne doit pas créer de fausse alerte.

# Pourquoi : le compteur ne recule que dans deux cas, le rebouclage après 9999 et le
# redémarrage du programme. Personne ne redémarre l'automate sans intervention prévue,
# et c'est ce qu'on voit après le remplacement du programme par l'API 8443.
function check_restart(c: connection, plc: addr, value: count)
	{
	if ( plc !in heartbeats || value >= heartbeats[plc]$value )
		return;

	# Rebouclage normal si 9999 a pu être atteint depuis la dernière valeur connue.
	local h = heartbeats[plc];
	local elapsed = network_time() - h$since;
	if ( h$value + interval_to_double(elapsed + heartbeat_max) > heartbeat_max_value )
		return;

	NOTICE([$note=PLC_Restarted, $conn=c,
	        $msg=fmt("Programme de %s redemarre : heartbeat passe de %d a %d en %.1f s", plc,
	                 h$value, value, interval_to_double(elapsed)),
	        $sub="T0816,T0843", $identifier=cat(plc), $suppress_for=10sec]);
	}

# --- D18 : niveau figé ------------------------------------------------------------------
#
# Pourquoi : la cuve se remplit ou se vide toujours, son niveau change donc à chaque
# seconde. S'il se fige alors que le programme tourne, soit la mesure est fausse, soit
# plus rien ne coule : c'est l'effet d'une consigne basse mise à 0, qui bloque la cuve
# en alarme. Programme arrêté : c'est Heartbeat_Frozen qui le signale.

function check_level(c: connection, plc: addr, value: count)
	{
	local now = network_time();
	# Après un trou de lecture, le niveau a pu bouger sans qu'on le voie.
	if ( plc !in levels || levels[plc]$value != value ||
	     now - levels[plc]$last_read >= silence_max )
		{
		levels[plc] = Level($value=value, $since=now, $last_read=now);
		return;
		}

	local l = levels[plc];
	l$last_read = now;
	if ( now - l$since < level_frozen_max || plc !in heartbeats ||
	     now - heartbeats[plc]$since >= heartbeat_max )
		return;

	NOTICE([$note=Level_Frozen, $conn=c,
	        $msg=fmt("Niveau de %s fige a %d depuis %.0f s, programme en marche", plc, value,
	                 interval_to_double(now - l$since)),
	        $sub="T0832", $identifier=cat(plc), $suppress_for=5min]);
	}

# --- D17 : cadence de la pompe --------------------------------------------------------
#
# Pourquoi : la cuve met environ deux minutes à se vider puis se remplir. Des
# démarrages plus rapprochés veulent dire que la régulation a changé : consignes trop
# proches ou programme remplacé. Ce signal vient du procédé : il reste visible si la
# modification est passée par l'API chiffrée, sans aucune écriture Modbus.

function check_pump_starts(c: connection, plc: addr, value: count)
	{
	local now = network_time();
	if ( plc !in pump_starts )
		{
		pump_starts[plc] = PumpStarts($value=value, $last_read=now);
		return;
		}

	local p = pump_starts[plc];
	local blind = now - p$last_read >= silence_max;
	p$last_read = now;
	if ( value == p$value )
		return;

	# Un compteur qui recule vient d'un redémarrage de l'automate ou du rebouclage. Après
	# un trou de lecture, l'heure du démarrage est inconnue : on attend le suivant.
	local usable = value > p$value && ! blind;
	local starts = usable ? value - p$value : 0;
	p$value = value;
	if ( ! usable )
		{
		delete p$since;
		return;
		}

	if ( p?$since && now - p$since < starts * pump_cycle_min )
		NOTICE([$note=Pump_Short_Cycling, $conn=c,
		        $msg=fmt("Pompe de %s : %d demarrage(s) en %.0f s, minimum attendu %.0f s", plc,
		                 starts, interval_to_double(now - p$since),
		                 interval_to_double(starts * pump_cycle_min)),
		        $sub="T0831", $identifier=cat(plc), $suppress_for=5min]);
	p$since = now;
	}

event modbus_read_holding_registers_response(c: connection, headers: ModbusHeaders,
                                             registers: ModbusRegisters)
	{
	if ( ! c?$ot_fc3 || headers$tid !in c$ot_fc3 )
		return;

	local start = c$ot_fc3[headers$tid];
	delete c$ot_fc3[headers$tid];
	if ( headers$uid != unit_id )
		return;

	local plc = c$id$resp_h;
	for ( i, v in registers )
		{
		local reg = start + i;
		if ( is_setpoint(reg) )
			setpoints[plc, reg] = v;
		if ( reg == level_reg )
			check_level(c, plc, v);
		if ( reg == pump_starts_reg )
			check_pump_starts(c, plc, v);

		if ( reg != heartbeat_reg )
			next;

		if ( plc !in heartbeats || heartbeats[plc]$value != v )
			{
			check_restart(c, plc, v);
			heartbeats[plc] = Heartbeat($value=v, $since=network_time(), $last_read=network_time());
			next;
			}

		# Après un trou de lecture, la même valeur ne prouve rien : le programme a pu
		# tourner, ou redémarrer. La durée repart de zéro.
		if ( network_time() - heartbeats[plc]$last_read >= silence_max )
			heartbeats[plc]$since = network_time();
		heartbeats[plc]$last_read = network_time();

		if ( network_time() - heartbeats[plc]$since >= heartbeat_max )
			NOTICE([$note=Heartbeat_Frozen, $conn=c,
			        $msg=fmt("Heartbeat de %s fige a %d depuis %.1f s", plc, v,
			                 interval_to_double(network_time() - heartbeats[plc]$since)),
			        $sub="T0858,T0816", $identifier=cat(plc), $suppress_for=1min]);
		}
	}

event modbus_exception(c: connection, headers: ModbusHeaders, code: count)
	{
	if ( c?$ot_fc3 )
		delete c$ot_fc3[headers$tid];

	# Pourquoi : la baseline ne contient aucune exception. Une rafale montre un outil
	# qui essaie des adresses, des fonctions ou des units que l'automate refuse.
	count_event(Exception_Scan, c$id$orig_h, "", exception_count, exception_window,
	            "Exceptions Modbus provoquees", "T0888,T0861");
	}

# --- D15 : trames illisibles ------------------------------------------------------------
#
# Pourquoi : l'IHM et l'automate n'échangent que des trames valides. Une trame
# corrompue vient d'un outil de test, d'un exploit ou d'une tentative d'aveugler la
# sonde (voir DPD::ignore_violations plus haut).

event analyzer_violation_info(atype: AllAnalyzers::Tag, info: AnalyzerViolationInfo)
	{
	if ( atype != Analyzer::ANALYZER_MODBUS || ! info?$c )
		return;

	NOTICE([$note=Malformed_Frame, $conn=info$c,
	        $msg=fmt("Trame Modbus illisible entre %s et %s : %s", info$c$id$orig_h,
	                 info$c$id$resp_h, info$reason),
	        $sub="T0866", $identifier=cat(info$c$id$orig_h, info$c$id$resp_h),
	        $suppress_for=1min]);
	}

# --- D13 : plan d'ingénierie ----------------------------------------------------------
#
# Pourquoi : c'est par ce port qu'on remplace le programme de l'automate. Le contenu
# est chiffré : la sonde ne voit ni l'URL, ni le programme transféré, seulement la
# connexion. Depuis le poste d'ingénierie, chaque session doit donc correspondre à une
# intervention prévue. Depuis toute autre machine, la tentative suffit : même refusée,
# elle montre que quelqu'un cherche à administrer l'automate.

event new_connection(c: connection)
	{
	if ( c$id$resp_p != engineering_port )
		return;

	# Pourquoi : essayer des mots de passe ou parcourir l'API demande beaucoup de
	# connexions, y compris depuis un poste d'ingénierie compromis.
	count_event(Engineering_Burst, c$id$orig_h, "", engineering_connections,
	            engineering_window, "Connexions vers l'API de l'automate", "T0886");

	if ( c$id$orig_h in engineering_hosts )
		return;

	NOTICE([$note=Engineering_Access_Unknown_Host, $conn=c,
	        $msg=fmt("Connexion de %s vers l'API de l'automate %s : machine inconnue du plan d'ingenierie",
	                 c$id$orig_h, c$id$resp_h),
	        $sub="T0886,T0843", $identifier=cat(c$id$orig_h, c$id$resp_h),
	        $suppress_for=10min]);
	}

event ssl_established(c: connection)
	{
	if ( c$id$resp_p != engineering_port || c$id$orig_h !in engineering_hosts )
		return;

	NOTICE([$note=Engineering_Access, $conn=c,
	        $msg=fmt("Session TLS de %s vers l'API de l'automate %s : a rapprocher d'une intervention prevue",
	                 c$id$orig_h, c$id$resp_h),
	        $sub="T0886", $identifier=cat(c$id$orig_h, c$id$resp_h), $suppress_for=10min]);
	}
