#include "httpd.h"
#include "http_config.h"
#include "http_core.h"
#include "http_main.h"
#include "http_log.h"
#include <rsbac/types.h>
#include <rsbac/syscalls.h>
#include <rsbac/error.h>
#include <rsbac/cap_getname.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include "nls.h"

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif


#ifdef EAPI
#include "ap_ctx.h"
#include "http_conf_globals.h"
#endif

#define MODULE_SIGNATURE "mod_jail_rsbac/0.0.1"
module MODULE_VAR_EXPORT jail_module;

typedef struct {
	char *jail_dir;
	rsbac_jail_ip_t jail_rsbac_ip;
	rsbac_jail_flags_t jail_rsbac_flags;
	rsbac_cap_vector_t jail_rsbac_max_caps;
	rsbac_jail_scd_vector_t jail_rsbac_scd_get;
	rsbac_jail_scd_vector_t jail_rsbac_scd_modify;
} jail_srv_config;

#ifdef EAPI
typedef struct {
	int initcount;
} jail_ctx_rec;
#endif

int jail_init_now() {
	
#ifndef EAPI
	if(getenv("APACHE_MOD_JAIL_INIT")!=NULL) {
		unsetenv("APACHE_MOD_JAIL_INIT");
		return 1;
	} else {
		setenv("APACHE_MOD_JAIL_INIT", "", 0);
		return 0;
	}
#else
jail_ctx_rec *m;

	m=(jail_ctx_rec *)ap_ctx_get(ap_global_ctx, "jail_module");
	if(m->initcount==0) {
		m->initcount=1;
		return 0;
	} else return 1;
#endif
}

void jail_init_ctx() {
#ifdef EAPI
jail_ctx_rec *m;
pool *p;

	m=ap_ctx_get(ap_global_ctx, "jail_module");
	if(m==NULL) {
		p=ap_make_sub_pool(NULL);
		m=ap_palloc(p, sizeof(jail_ctx_rec));
		m->initcount=0;
		ap_ctx_set(ap_global_ctx, "jail_module", m);
	}
	return;
#else
	unsetenv("__APACHE_MOD_JAIL_INIT");
#endif
}
	

void jail_init(server_rec *s, pool *p) {
jail_srv_config *cfg = (jail_srv_config *)ap_get_module_config(s->module_config, &jail_module);

	
	ap_add_version_component(MODULE_SIGNATURE);
	if(cfg->jail_dir==NULL) 
		return;
	jail_init_ctx();
	if(jail_init_now()) {
		if(rsbac_jail(RSBAC_JAIL_VERSION,cfg->jail_dir,cfg->jail_rsbac_ip,cfg->jail_rsbac_flags,
					cfg->jail_rsbac_max_caps,cfg->jail_rsbac_scd_get,cfg->jail_rsbac_scd_modify) != 0) {
		 ap_log_error(APLOG_MARK, APLOG_ERR, s, "jail to %s failed.",
			cfg->jail_dir);
		 return;
		}
		if(chdir("/")<0) {
		 ap_log_error(APLOG_MARK, APLOG_ERR, s, "chdir to / failed.");
		 return;
		}
#ifndef EAPI
		ap_log_error(APLOG_MARK, APLOG_NOTICE | APLOG_NOERRNO, s,
		"mod_jail_rsbac: jailed root to %s (environment magic).",
		cfg->jail_dir);
#else
		ap_log_error(APLOG_MARK, APLOG_NOTICE | APLOG_NOERRNO, s,
		"mod_jail_rsbac: jailed root to %s (EAPI mode).",
		cfg->jail_dir);
#endif
	}
}

static void *jail_create_srv_config(pool *p, server_rec *s) {
jail_srv_config *cfg = (jail_srv_config *)ap_pcalloc(p, sizeof(jail_srv_config));
if(cfg==NULL) return NULL;
	jail_init_ctx();
	cfg->jail_dir=NULL;
	/*We initialise rsbac_jail arg to defaults values */
	cfg->jail_rsbac_flags = 0;
	cfg->jail_rsbac_max_caps = -1;
	cfg->jail_rsbac_scd_get = 0;
	cfg->jail_rsbac_scd_modify = 0;

	return cfg;
}

static const char *cmd_jail_dir(cmd_parms *cmd, void *dummy, char *p1) {
	    jail_srv_config *cfg = (jail_srv_config *)ap_get_module_config(cmd->server->module_config, &jail_module);
	    	if(!ap_is_directory(p1))
			return "jail to something that is not a directory";
	        cfg->jail_dir = p1;
		return NULL;
}

static const char *cmd_jail_addr(cmd_parms *cmd, void *dummy, char *p1) {
	    jail_srv_config *cfg = (jail_srv_config *)ap_get_module_config(cmd->server->module_config, &jail_module);
	    struct in_addr addr;	
	    if(!inet_aton(p1, &addr))
			return "RsbacJailAddr: Invalid IP address";
	    cfg->jail_rsbac_ip = addr.s_addr;
	    return NULL;
}
static const char *cmd_jail_flags(cmd_parms *cmd, void *dummy, const char *flags){
	 jail_srv_config *cfg = (jail_srv_config *)ap_get_module_config(cmd->server->module_config, &jail_module);
		
		
	 while(flags[0])
	 {
			char *flag = ap_getword_conf(cmd->pool, &flags);
			if(ap_strcmp_match(flag, "allow_external_ipc") == 0){
				cfg->jail_rsbac_flags |= JAIL_allow_external_ipc;
				}
			else if(ap_strcmp_match(flag,"allow_all_net_family") == 0){
				cfg->jail_rsbac_flags |= JAIL_allow_all_net_family;
			}
			else if(ap_strcmp_match(flag,"allow_inet_raw") == 0){
				cfg->jail_rsbac_flags |= JAIL_allow_inet_raw;
			}	
			else if(ap_strcmp_match(flag,"allow_inet_localhost") == 0){
				cfg->jail_rsbac_flags |= JAIL_allow_inet_localhost;
			}
			else if(ap_strcmp_match(flag,"JAIL_allow_dev_read") == 0){
				cfg->jail_rsbac_flags |= JAIL_allow_dev_read;
			}
			else if(ap_strcmp_match(flag,"allow_dev_write") == 0){
				cfg->jail_rsbac_flags |= JAIL_allow_dev_write;
			}
			else if(ap_strcmp_match(flag,"allow_dev_get_status") == 0){
				cfg->jail_rsbac_flags |= JAIL_allow_dev_get_status;
			}
			else if(ap_strcmp_match(flag,"allow_dev_mod_system") == 0){
				cfg->jail_rsbac_flags |= JAIL_allow_dev_mod_system;
			}
			else if(ap_strcmp_match(flag,"allow_tty_open") == 0){
				cfg->jail_rsbac_flags |= JAIL_allow_tty_open;
			}
			else {
			return "RsbacJailFlags: Invalid Flag";	
			}
			return NULL;
	 }
}
static const command_rec jail_cmds[] = {
	{ "JailDir", cmd_jail_dir, NULL, RSRC_CONF, TAKE1, "path to a new root directory"},
	{ "RsbacJailAddr", cmd_jail_addr, NULL, RSRC_CONF, TAKE1, "limit to IP address"},
	{ "RsbacJailFlags",cmd_jail_flags, NULL, RSRC_CONF, RAW_ARGS, "set restrictions flags"},
	{ NULL }
};

	
module MODULE_VAR_EXPORT jail_module = {
    STANDARD_MODULE_STUFF,
    jail_init,
    NULL,			/* create per-dir    config structures */
    NULL,		        /* merge  per-dir    config structures */
    jail_create_srv_config,   /* create per-server config structures */
    NULL,                       /* merge  per-server config structures */
    jail_cmds,                   /* table of config file commands       */
    NULL,                       /* [#8] MIME-typed-dispatched handlers */
    NULL,                       /* [#1] URI to filename translation    */
    NULL,                       /* [#4] validate user id from request  */
    NULL,                       /* [#5] check if the user is ok _here_ */
    NULL,                       /* [#3] check access by host address   */
    NULL,                       /* [#6] determine MIME type            */
    NULL,	                /* [#7] pre-run fixups                 */
    NULL,                       /* [#9] log a transaction              */
    NULL,                       /* [#2] header parser                  */
    NULL,                       /* child_init                          */
    NULL,                       /* child_exit                          */
    NULL                        /* [#0] post read-request              */
};

