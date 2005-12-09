#include <dlfcn.h>
#include "ap_config.h"
#include "httpd.h"
#include "http_config.h"
#include "http_core.h"
#include "http_log.h"
#include <rsbac/types.h>
#include <rsbac/syscalls.h>
#include <rsbac/error.h>
#include <rsbac/cap_getname.h>

#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>


#include "apr.h"
#include "apr_pools.h"

#define MODULE_SIGNATURE "mod_jail/0.1"
module AP_MODULE_DECLARE_DATA jail_module;

typedef struct {
	char *jail_dir;
        rsbac_jail_ip_t jail_rsbac_ip;
        rsbac_jail_flags_t jail_rsbac_flags;
        rsbac_cap_vector_t jail_rsbac_max_caps;
        rsbac_jail_scd_vector_t jail_rsbac_scd_get;
        rsbac_jail_scd_vector_t jail_rsbac_scd_modify;
} jail_srv_config;

typedef struct {
	int initcount;
} jail_ctx;

int jail_init_now(server_rec *s) {
	apr_pool_t *pool=s->process->pool;
	jail_ctx *c;

	apr_pool_userdata_get((void **)&c, "jail_module_ctx", pool);
	if(c) {
		return (c->initcount++);
	}
	c = (jail_ctx *)apr_palloc(pool, sizeof(*c));
	c->initcount=1;
	apr_pool_userdata_set(c, "jail_module_ctx", apr_pool_cleanup_null,
			pool);
	return 0;
}

static void *jail_create_srv_config(apr_pool_t *p, server_rec *s) {
	jail_srv_config *cfg = apr_pcalloc(p, sizeof(jail_srv_config));
	
	cfg->jail_dir=NULL;
        /*We initialise some rsbac_jail args to defaults values */
        cfg->jail_rsbac_flags = 0;
        cfg->jail_rsbac_max_caps = -1;
        cfg->jail_rsbac_scd_get = 0;
        cfg->jail_rsbac_scd_modify = 0;
					
	return cfg;
}

static const char *cmd_jail_dir(cmd_parms *cmd, void *dummy, const char *p1) {
	jail_srv_config *cfg = (jail_srv_config *)ap_get_module_config(cmd->server->module_config, &jail_module);
	const char *err;

	if((err=ap_check_cmd_context(cmd, GLOBAL_ONLY))) return err;
	if(!ap_is_directory(cmd->pool, p1)) {
		return "Jail to something that is not a directory";
	}
	cfg->jail_dir=(char *)p1;
	return NULL;
}

static const char *cmd_jail_addr(cmd_parms *cmd, void *dummy, char *p1){
	jail_srv_config *cfg = (jail_srv_config *)ap_get_module_config(cmd->server->module_config, &jail_module);
	struct in_addr addr;
	if(!inet_aton(p1, &addr))
			return "Invalid IP address";
	 cfg->jail_rsbac_ip = addr.s_addr;
	  return NULL;
}
		
static const char *cmd_jail_flags(cmd_parms *cmd, void *dummy, char *flag){
	         jail_srv_config *cfg = (jail_srv_config *)ap_get_module_config(cmd->server->module_config, &jail_module);


        if(ap_strcmp_match(flag, "allow_external_ipc") == 0){
                cfg->jail_rsbac_flags |= JAIL_allow_external_ipc;
                return NULL;
         }
        if(ap_strcmp_match(flag,"allow_all_net_family") == 0){
                cfg->jail_rsbac_flags |= JAIL_allow_all_net_family;
                return NULL;
         }
        if(ap_strcmp_match(flag,"allow_inet_raw") == 0){
                cfg->jail_rsbac_flags |= JAIL_allow_inet_raw;
                return NULL;
        }
        if(ap_strcmp_match(flag,"allow_inet_localhost") == 0){
                cfg->jail_rsbac_flags |= JAIL_allow_inet_localhost;
                return NULL;
        }
        if(ap_strcmp_match(flag,"JAIL_allow_dev_read") == 0){
                cfg->jail_rsbac_flags |= JAIL_allow_dev_read;
                return NULL;
        }
        if(ap_strcmp_match(flag,"allow_dev_write") == 0){
                cfg->jail_rsbac_flags |= JAIL_allow_dev_write;
                return NULL;
        }
        if(ap_strcmp_match(flag,"allow_dev_get_status") == 0){
                cfg->jail_rsbac_flags |= JAIL_allow_dev_get_status;
                return NULL;
        }
        if(ap_strcmp_match(flag,"allow_dev_mod_system") == 0){
                cfg->jail_rsbac_flags |= JAIL_allow_dev_mod_system;
		return NULL;
	}
	if(ap_strcmp_match(flag,"allow_tty_open") == 0){
                cfg->jail_rsbac_flags |= JAIL_allow_tty_open;
                return NULL;
        }
        return "RsbacJailFlags: Invalid Flag";
}
								 
static int jail_init(apr_pool_t *p, apr_pool_t *plog, apr_pool_t *ptemp, server_rec *s) {
jail_srv_config *cfg = (jail_srv_config *)ap_get_module_config(s->module_config, &jail_module);

	ap_add_version_component(p, MODULE_SIGNATURE);
	if(cfg->jail_dir==NULL) return OK;
	if(jail_init_now(s)==1) {
		if(rsbac_jail(RSBAC_JAIL_VERSION, cfg->jail_dir,
							cfg->jail_rsbac_ip, cfg->jail_rsbac_flags,
							cfg->jail_rsbac_max_caps, cfg->jail_rsbac_scd_get,
							cfg->jail_rsbac_scd_modify) !=0 ) {
			ap_log_error(APLOG_MARK, APLOG_ERR, 0, s, "could not jail to %s.",cfg->jail_dir);
			return !OK;
		}
		if(chdir("/")<0) {
			ap_log_error(APLOG_MARK, APLOG_ERR, 0, s, "could not chdir to '/'.");
			return !OK;
		}
		ap_log_error(APLOG_MARK, APLOG_NOTICE|APLOG_NOERRNO, 0, s, "mod_jail: changed root to %s.",cfg->jail_dir);
		return OK;
	}
	else return OK;
}

static void register_hooks(apr_pool_t *p) {
	/* we want to be loaded last, except for mod_fcgid... and other ? */
	static const char * const jailPost[] = {
		"mod_fcgid.c",
		"mod_cgid.c",
		NULL
	};

	ap_hook_post_config(jail_init, NULL, jailPost, APR_HOOK_REALLY_LAST);
}

static const command_rec jail_cmds[] = {

	AP_INIT_TAKE1("JailDir", cmd_jail_dir, NULL, RSRC_CONF, "path to a new root directory"),
	AP_INIT_TAKE1("RsbacJailAddr", cmd_jail_addr, NULL, RSRC_CONF, "limit to IP address"),
	AP_INIT_ITERATE("RsbacJailFlags", cmd_jail_flags, NULL, RSRC_CONF, "set restriction flags"),
	{ NULL }
};

module AP_MODULE_DECLARE_DATA jail_module = {
   STANDARD20_MODULE_STUFF,
   NULL,			 /* create per-dir    config structures */
   NULL,		         /* merge  per-dir    config structures */
   jail_create_srv_config,     /* create per-server config structures */
   NULL,                         /* merge  per-server config structures */
   jail_cmds,                  /* table of config file commands       */
   register_hooks                /* register hooks                      */
};

