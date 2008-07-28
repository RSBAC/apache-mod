APXS	:=	apxs

all: apache2-next

apache: 
	${APXS} -ci -lrsbac mod_rsbac.c
apache2:
	${APXS} -ci -lrsbac mod_rsbac.c
apache2-next:
	${APXS} -ci -lrsbac -DKERNEL_NEXT mod_rsbac.c

clean:
	rm -f *.o
	rm -f *.slo
	rm -f *.loT
	rm -f *.lo
	
distclean: clean
	rm -f *.la

.PHONY: clean distclean all
