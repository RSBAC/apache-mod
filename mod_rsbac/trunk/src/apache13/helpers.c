#include <string.h>
#include "helpers.h"


void uint_to_str(unsigned int n, char * str) {
 /*Quick and dirty way to do that, should be included elsewhere also */
    char c;
    char * ptr = str;
    *ptr = '\0';
    if ( !n ) {
        *ptr++ = '0';
    } else {
        while(n) {
            *ptr++ = '0' + (n % 10);
            n /= 10;
        }
    }
    *ptr = '\0';
    str_rev(str);
}


void str_rev (char * str) {
    char c;
    char * end = str + strlen(str) - 1;
    for (;str < end; str++, end--) {
        c = *str;
        *str = *end;
        *end = c;
    }
}
