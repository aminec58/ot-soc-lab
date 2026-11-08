(* =========================================================================
   OT-SOC lab - Station de pompage STP-01                (github.com/aminec58)
   Cible : OpenPLC Runtime v4 (Editor v4 / STruC++), compatible v3 (MatIEC)
   Tache : cyclique 100 ms -> CYCLE_S de FB_SimCuve doit correspondre

   Carte Modbus (mapping par defaut OpenPLC, identique v3/v4) :
     Coils  0-3       %QX0.0-%QX0.3  pompe, vanne, alarme HH, alarme LL (FC1)
     HR     0-4       %QW0-%QW4      mesures, reecrites a chaque cycle  (FC3)
     HR     1024-1027 %MW0-%MW3      consignes en pour-mille            (FC3)
   ========================================================================= *)

FUNCTION_BLOCK FB_SimCuve
  (* Modele procede : cuve remplie par la pompe, videe par la vanne de sortie.
     Isole de la commande : remplacable plus tard par une vraie E/S. *)
  VAR_INPUT
    pompe : BOOL;
    vanne : BOOL;
  END_VAR
  VAR_OUTPUT
    niveau       : INT;  (* 0..1000 = 0,0..100,0 % *)
    debit_sortie : INT;  (* en 0,1 %/s *)
  END_VAR
  VAR
    niveau_pct    : REAL := 50.0;
    demande       : REAL := 0.4;
    en_pointe     : BOOL := FALSE;
    t_demande     : TON;
  END_VAR
  VAR CONSTANT
    CYCLE_S  : REAL := 0.1;  (* = periode de la tache, en s *)
    Q_POMPE  : REAL := 1.2;  (* %/s apporte par la pompe *)
    Q_CREUSE : REAL := 0.4;  (* %/s consommation creuse *)
    Q_POINTE : REAL := 0.9;  (* %/s consommation de pointe *)
  END_VAR

  (* Profil de consommation : alterne creuse / pointe toutes les 60 s *)
  t_demande(IN := NOT t_demande.Q, PT := T#60s);
  IF t_demande.Q THEN
    en_pointe := NOT en_pointe;
  END_IF;
  IF en_pointe THEN
    demande := Q_POINTE;
  ELSE
    demande := Q_CREUSE;
  END_IF;

  IF pompe THEN
    niveau_pct := niveau_pct + Q_POMPE * CYCLE_S;
  END_IF;
  IF vanne THEN
    niveau_pct := niveau_pct - demande * CYCLE_S;
  END_IF;
  niveau_pct := LIMIT(0.0, niveau_pct, 100.0);  (* 100 % = trop-plein *)

  niveau := REAL_TO_INT(niveau_pct * 10.0);
  IF vanne THEN
    debit_sortie := REAL_TO_INT(demande * 10.0);
  ELSE
    debit_sortie := 0;
  END_IF;
END_FUNCTION_BLOCK


FUNCTION_BLOCK FB_CommandeCuve
  (* Pompe P-101 en hysteresis bas/haut, securites HH (trop-plein) et LL.
     Consignes non bornees : volontaire, cf. scenarios de test du jalon 3. *)
  VAR_INPUT
    niveau  : INT;
    sp_bas  : INT;  (* demarrage pompe *)
    sp_haut : INT;  (* arret pompe *)
    sp_tb   : INT;  (* tres bas  -> alarme LL, vanne fermee *)
    sp_th   : INT;  (* tres haut -> alarme HH, pompe forcee a l'arret *)
  END_VAR
  VAR_OUTPUT
    pompe         : BOOL;
    vanne         : BOOL;
    alarme_hh     : BOOL;
    alarme_ll     : BOOL;
    nb_demarrages : INT;  (* 0..9999, reboucle *)
    etat          : INT;  (* 1 remplissage, 2 vidange, 3 alarme HH, 4 alarme LL *)
  END_VAR
  VAR
    front_pompe : R_TRIG;
  END_VAR
  VAR CONSTANT
    HYST_LL : INT := 50;  (* reouverture vanne a LL + 5 % *)
  END_VAR

  alarme_hh := niveau >= sp_th;
  alarme_ll := niveau <= sp_tb;

  IF alarme_hh THEN
    pompe := FALSE;
  ELSIF niveau <= sp_bas THEN
    pompe := TRUE;
  ELSIF niveau >= sp_haut THEN
    pompe := FALSE;
  END_IF;

  IF alarme_ll THEN
    vanne := FALSE;
  ELSIF niveau >= sp_tb + HYST_LL THEN
    vanne := TRUE;
  END_IF;

  front_pompe(CLK := pompe);
  IF front_pompe.Q THEN
    nb_demarrages := (nb_demarrages + 1) MOD 10000;
  END_IF;

  IF alarme_hh THEN
    etat := 3;
  ELSIF alarme_ll THEN
    etat := 4;
  ELSIF pompe THEN
    etat := 1;
  ELSE
    etat := 2;
  END_IF;
END_FUNCTION_BLOCK


PROGRAM station_pompage
  VAR
    pompe_p101    AT %QX0.0 : BOOL;
    vanne_xv101   AT %QX0.1 : BOOL;
    alarme_hh     AT %QX0.2 : BOOL;
    alarme_ll     AT %QX0.3 : BOOL;
    niveau_lt101  AT %QW0 : INT;
    debit_sortie  AT %QW1 : INT;
    nb_demarrages AT %QW2 : INT;
    etat_station  AT %QW3 : INT;
    heartbeat     AT %QW4 : INT;
    sp_bas        AT %MW0 : INT := 300;
    sp_haut       AT %MW1 : INT := 800;
    sp_tb         AT %MW2 : INT := 100;
    sp_th         AT %MW3 : INT := 950;
  END_VAR
  VAR
    sim    : FB_SimCuve;
    cmd    : FB_CommandeCuve;
    cycles : INT := 0;
    vie    : INT := 0;
  END_VAR

  (* 1. Procede : repond a l'etat des actionneurs du cycle precedent *)
  sim(pompe := pompe_p101, vanne := vanne_xv101);

  (* 2. Commande *)
  cmd(niveau := sim.niveau, sp_bas := sp_bas, sp_haut := sp_haut,
      sp_tb := sp_tb, sp_th := sp_th);

  (* 3. Compteur de vie : +1/s (10 cycles de 100 ms) *)
  cycles := cycles + 1;
  IF cycles >= 10 THEN
    cycles := 0;
    vie := (vie + 1) MOD 10000;
  END_IF;

  (* 4. Image des sorties : tout est reecrit a chaque cycle *)
  pompe_p101    := cmd.pompe;
  vanne_xv101   := cmd.vanne;
  alarme_hh     := cmd.alarme_hh;
  alarme_ll     := cmd.alarme_ll;
  niveau_lt101  := sim.niveau;
  debit_sortie  := sim.debit_sortie;
  nb_demarrages := cmd.nb_demarrages;
  etat_station  := cmd.etat;
  heartbeat     := vie;
END_PROGRAM


(* v3 / STruC++ uniquement. Sous Editor v4 : ne pas coller ce bloc,
   creer la tache (cyclique, 100 ms) et l'instance dans Res0. *)
CONFIGURATION Config0
  RESOURCE Res0 ON PLC
    TASK tache_100ms(INTERVAL := T#100ms, PRIORITY := 0);
    PROGRAM inst_stp01 WITH tache_100ms : station_pompage;
  END_RESOURCE
END_CONFIGURATION
