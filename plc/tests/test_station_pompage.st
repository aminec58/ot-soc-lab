(* Tests unitaires de la logique automate (STruC++, sans automate) :
   strucpp plc/station_pompage.st --test plc/tests/test_station_pompage.st *)

TEST 'Pompe : hysteresis seuil bas / seuil haut'
  VAR c : FB_CommandeCuve; END_VAR
  c(niveau := 500, sp_bas := 300, sp_haut := 800, sp_tb := 100, sp_th := 950);
  ASSERT_FALSE(c.pompe);
  c(niveau := 300, sp_bas := 300, sp_haut := 800, sp_tb := 100, sp_th := 950);
  ASSERT_TRUE(c.pompe);
  c(niveau := 600, sp_bas := 300, sp_haut := 800, sp_tb := 100, sp_th := 950);
  ASSERT_TRUE(c.pompe, 'zone morte : etat maintenu');
  c(niveau := 800, sp_bas := 300, sp_haut := 800, sp_tb := 100, sp_th := 950);
  ASSERT_FALSE(c.pompe);
  ASSERT_EQ(c.nb_demarrages, 1);
END_TEST

TEST 'Securite HH prioritaire sur le seuil bas'
  VAR c : FB_CommandeCuve; END_VAR
  c(niveau := 250, sp_bas := 300, sp_haut := 800, sp_tb := 100, sp_th := 200);
  ASSERT_TRUE(c.alarme_hh);
  ASSERT_FALSE(c.pompe);
  ASSERT_EQ(c.etat, 3);
END_TEST

TEST 'Securite LL : vanne fermee, reouverture a LL + 5 %'
  VAR c : FB_CommandeCuve; END_VAR
  c(niveau := 100, sp_bas := 300, sp_haut := 800, sp_tb := 100, sp_th := 950);
  ASSERT_FALSE(c.vanne);
  ASSERT_EQ(c.etat, 4);
  c(niveau := 140, sp_bas := 300, sp_haut := 800, sp_tb := 100, sp_th := 950);
  ASSERT_FALSE(c.vanne, 'hysteresis : toujours fermee');
  c(niveau := 150, sp_bas := 300, sp_haut := 800, sp_tb := 100, sp_th := 950);
  ASSERT_TRUE(c.vanne);
END_TEST

TEST 'Simulation : bascule creuse / pointe apres 60 s'
  VAR s : FB_SimCuve; END_VAR
  s(pompe := FALSE, vanne := TRUE);
  ASSERT_EQ(s.debit_sortie, 4);
  ADVANCE_TIME(60000000000);
  s(pompe := FALSE, vanne := TRUE);
  ASSERT_EQ(s.debit_sortie, 9);
END_TEST

(* Boucles = cycles de 100 ms. ADVANCE_TIME n'est pas autorise dans une
   boucle : la demande reste en creuse, la logique de commande est couverte. *)
TEST 'Integration 10 min : cycle normal sans alarme'
  VAR uut : station_pompage; i : INT; n_min : INT := 1000; n_max : INT := 0; alarme : BOOL := FALSE; END_VAR
  FOR i := 1 TO 6000 DO
    uut();
    n_min := MIN(n_min, uut.niveau_lt101);
    n_max := MAX(n_max, uut.niveau_lt101);
    alarme := alarme OR uut.alarme_hh OR uut.alarme_ll;
  END_FOR;
  ASSERT_GE(n_min, 295);
  ASSERT_LE(n_max, 805);
  ASSERT_FALSE(alarme);
  ASSERT_GE(uut.nb_demarrages, 3);
  ASSERT_EQ(uut.heartbeat, 600);
END_TEST

TEST 'Ecriture FC5 sur un coil : ecrasee au cycle suivant'
  VAR uut : station_pompage; END_VAR
  uut();
  ASSERT_FALSE(uut.pompe_p101);
  uut.pompe_p101 := TRUE;
  uut();
  ASSERT_FALSE(uut.pompe_p101);
END_TEST

TEST 'Ecriture FC6 consigne haute = 1000 : HH atteint, pompe coupee'
  VAR uut : station_pompage; i : INT; vu_hh : BOOL := FALSE; n_max : INT := 0; END_VAR
  uut.sp_haut := 1000;
  FOR i := 1 TO 6000 DO
    uut();
    n_max := MAX(n_max, uut.niveau_lt101);
    IF uut.alarme_hh THEN
      vu_hh := TRUE;
      ASSERT_FALSE(uut.pompe_p101);
    END_IF;
  END_FOR;
  ASSERT_TRUE(vu_hh);
  ASSERT_LE(n_max, 960);
END_TEST

TEST 'Ecriture FC6 consigne basse = 0 : cuve a LL, distribution coupee'
  VAR uut : station_pompage; i : INT; END_VAR
  uut.sp_bas := 0;
  FOR i := 1 TO 3000 DO
    uut();
  END_FOR;
  ASSERT_TRUE(uut.alarme_ll);
  ASSERT_FALSE(uut.vanne_xv101);
  ASSERT_EQ(uut.debit_sortie, 0);
  ASSERT_EQ(uut.etat_station, 4);
END_TEST
