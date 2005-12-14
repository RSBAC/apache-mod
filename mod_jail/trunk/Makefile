all: apache2

apache: 
	apxs -cia -lrsbac mod_jail.c
	apxs -ci -lrsbac mod_jail.c
	
apache2:
	apxs2 -cia -lrsbac mod_jail.c
	apxs2 -ci -lrsbac mod_jail.c

clean:
	rm -f *.o
	rm -f *.slo
	rm -f *.loT
	rm -f *.lo
	
distclean: clean
	rm -f *.la

.PHONY: clean distclean all
