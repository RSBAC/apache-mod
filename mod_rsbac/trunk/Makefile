all: apache2

apache: 
	apxs -ci -lrsbac mod_rsbac.c
apache2:
	apxs2 -ci -lrsbac mod_rsbac.c

clean:
	rm -f *.o
	rm -f *.slo
	rm -f *.loT
	rm -f *.lo
	
distclean: clean
	rm -f *.la

.PHONY: clean distclean all
