#include "httpd.h"
#include "http_config.h"
#include "http_core.h"
#include "http_main.h"
#include "http_log.h"

#include <rsbac/types.h>
#include <rsbac/rc_data_structures.h>
#include <rsbac/getname.h>
#include <rsbac/rc_getname.h>
#include <rsbac/rc_types.h>
#include <rsbac/syscalls.h>
#include <rsbac/error.h>
#include <rsbac/cap_getname.h>
#include <rsbac/helpers.h>

#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <stdlib.h>

#include "nls.h"
#include "helpers.h"

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif


#ifdef EAPI
#include "ap_ctx.h"
#include "http_conf_globals.h"
#endif

#define MODULE_SIGNATURE "mod_rsbac/0.0.1"
module MODULE_VAR_EXPORT rsbac_module;

typedef struct {
    char *jail_dir;
    rsbac_jail_ip_t jail_rsbac_ip;
    rsbac_jail_flags_t jail_rsbac_flags;
    rsbac_cap_vector_t jail_rsbac_max_caps;
    rsbac_jail_scd_vector_t jail_rsbac_scd_get;
    rsbac_jail_scd_vector_t jail_rsbac_scd_modify;
} rsbac_srv_config;

typedef struct {
    table  *forced_role;
    char *path;
} rsbac_dir_config;

#ifdef EAPI
typedef struct {
    int initcount;
} rsbac_ctx_rec;
#endif

int mod_rsbac_init_now() {

#ifndef EAPI
    if(getenv("APACHE_MOD_RSBAC_INIT")!=NULL) {
        unsetenv("APACHE_MOD_RSBAC_INIT");
        return 1;
    } else {
        setenv("APACHE_MOD_RSBAC_INIT", "", 0);
        return 0;
    }
#else
    rsbac_ctx_rec *m;

    m=(rsbac_ctx_rec *)ap_ctx_get(ap_global_ctx, "rsbac_module");
    if(m->initcount==0) {
        m->initcount=1;
        return 0;
    } else return 1;
#endif
}

void mod_rsbac_init_ctx() {
#ifdef EAPI
    rsbac_ctx_rec *m;
    pool *p;

    m=ap_ctx_get(ap_global_ctx, "rsbac_module");
    if(m==NULL) {
        p=ap_make_sub_pool(NULL);
        m=ap_palloc(p, sizeof(rsbac_ctx_rec));
        m->initcount=0;
        ap_ctx_set(ap_global_ctx, "rsbac_module", m);
    }
    return;
#else
    unsetenv("__APACHE_MOD_RSBAC_INIT");
#endif
}

static int role_ct(request_rec * r) 
{
    rsbac_dir_config * dir = (rsbac_dir_config *) ap_get_module_config(r->per_dir_config,
            &rsbac_module);
    int res = 0;
    rsbac_rc_role_id_t role = 0;
    rsbac_rc_role_id_t current;
    char *path;
    path = (char* )ap_palloc(r->pool, sizeof(r->filename)); 
    path = ap_make_dirstr_parent(r->pool, r->filename);    

    const char * tmp = ap_table_get(dir->forced_role, path);

    if (tmp != NULL)
    {

        res = rsbac_rc_get_current_role(&current);
        role = (rsbac_rc_role_id_t) atol(ap_table_get(dir->forced_role, path));

        if ((role == current) && (res == 0))
            return OK;

        res = rsbac_rc_change_role(role);

        if (res) {
           ap_log_error(APLOG_MARK, APLOG_ERR | APLOG_NOERRNO , r->server,	
            "mod_rsbac: role change to %ld denied by RC, incompatible role while accessing %s",
                    role, path);
            return HTTP_FORBIDDEN;   
        } 
        ap_log_error(APLOG_MARK, APLOG_DEBUG | APLOG_NOERRNO , r->server,	
                "mod_rsbac: role change to %ld granted by RC",
                role);
        return OK;
    }
    return DECLINED;
}
void mod_rsbac_init(server_rec *s, pool *p) {
    rsbac_srv_config *cfg = (rsbac_srv_config *)ap_get_module_config(s->module_config, &rsbac_module);


    ap_add_version_component(MODULE_SIGNATURE);
    mod_rsbac_init_ctx();
    if(mod_rsbac_init_now()) {

        if(cfg->jail_dir!=NULL){ 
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
                    "mod_rsbac: jailed root to %s (environment magic).",
                    cfg->jail_dir);
#else
            ap_log_error(APLOG_MARK, APLOG_NOTICE | APLOG_NOERRNO, s,
                    "mod_rsbac: jailed root to %s (EAPI mode).",
                    cfg->jail_dir);
#endif

        }

    }
}
static void *rsbac_create_srv_config(pool *p, server_rec *s) {
    rsbac_srv_config *cfg = (rsbac_srv_config *)ap_pcalloc(p, sizeof(rsbac_srv_config));
    if(cfg==NULL) return NULL;
    mod_rsbac_init_ctx();
    cfg->jail_dir=NULL;
    /*We initialise rsbac_jail arg to defaults values */
    cfg->jail_rsbac_flags = 0;
    cfg->jail_rsbac_max_caps = -1;
    cfg->jail_rsbac_scd_get = 0;
    cfg->jail_rsbac_scd_modify = 0;
    return cfg;
}

static void *rsbac_create_dir_config(pool *p, char *dir) {
    rsbac_dir_config *cfg = (rsbac_dir_config *) ap_palloc(p, sizeof(rsbac_dir_config));
    cfg->forced_role = ap_make_table(p, 4);

    return cfg;
}

void *merge_rsbac_dir_configs (pool *p, void *parent_dirv, void *subdirv) {
    rsbac_dir_config *parent_dir = (rsbac_dir_config *)parent_dirv;
    rsbac_dir_config *subdir = (rsbac_dir_config *)subdirv;
    rsbac_dir_config *new =
        (rsbac_dir_config *)ap_palloc (p, sizeof(rsbac_dir_config));

    new->forced_role = ap_overlay_tables (p, subdir->forced_role,
            parent_dir->forced_role);

    return new;
}



static const char *cmd_jail_dir(cmd_parms *cmd, void *dummy, char *p1) {
    rsbac_srv_config *cfg = (rsbac_srv_config *)ap_get_module_config(cmd->server->module_config, &rsbac_module);
    if(!ap_is_directory(p1))
        return "rsbac to something that is not a directory";
    cfg->jail_dir = p1;
    return NULL;
}

static const char *cmd_jail_addr(cmd_parms *cmd, void *dummy, char *p1) {
    rsbac_srv_config *cfg = (rsbac_srv_config *)ap_get_module_config(cmd->server->module_config, &rsbac_module);
    struct in_addr addr;	
    if(!inet_aton(p1, &addr))
        return "RsbacJailAddr: Invalid IP address";
    cfg->jail_rsbac_ip = addr.s_addr;
    return NULL;
}
static const char *cmd_jail_flags(cmd_parms *cmd, void *dummy, const char *flags){
    rsbac_srv_config *cfg = (rsbac_srv_config *)ap_get_module_config(cmd->server->module_config, &rsbac_module);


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
    static const char
*cmd_rc_role_assign_internal(cmd_parms *cmd, rsbac_dir_config *dir_cfg,
        const char *role, int by_name)
{
    __u32 * role_array;
    __u32 role_number;
    union rsbac_rc_target_id_t tid;
    union rsbac_rc_item_value_t value;
    rsbac_list_ta_number_t ta_number;
    int i, nr_roles,j;
    char *path ;
    char  store[16]; /*ugly isn't it?*/ 

    ta_number =  0;
    role_number = atol(role);
    path =  ap_make_full_path(cmd->temp_pool,cmd->path,"");
    ap_no2slash(path);

    nr_roles = rsbac_rc_get_list(ta_number, RT_ROLE, &tid, RI_name, 0, NULL, NULL);
    role_array = (__u32 *) ap_palloc(cmd->temp_pool, nr_roles * sizeof(__u32));

    if (role_array == NULL)
        return "Out of Memory";

    nr_roles = rsbac_rc_get_list(ta_number, RT_ROLE,
            &tid,RI_name, nr_roles, role_array, NULL);

    for(i=0; i<nr_roles; i++)
    {
        tid.role = role_array[i];
        if(by_name)
        {
            if (rsbac_rc_get_item(ta_number, RT_ROLE,
                        &tid, &tid, RI_name, &value, NULL) == 0){

                if(ap_strcmp_match(value.name, role) == 0)
                {
                    uint_to_str(role_array[i],store);
                    ap_table_set(dir_cfg->forced_role, path, store);
                    return NULL; /*we assisgn the first name matched */
                }
            }
        }
        else {
            if ((ap_strcmp_match(role, "0") && !(role_number))) break; /*atol error*/
            if(role_array[i] == role_number){
                uint_to_str(role_array[i], store);
                ap_table_set(dir_cfg->forced_role, path, store);
                return NULL;
            }
        }
    }

    return "Role supplied is invalid";
}

    static const char 
*cmd_rsbac_role_assign(cmd_parms *cmd, rsbac_dir_config *dir_cfg, 
        const char *by, const char *role)
{

    if (ap_strcmp_match(by, "Name") == 0){
        return cmd_rc_role_assign_internal(cmd, dir_cfg, role, 1); 
    }
    if (ap_strcmp_match(by, "Number") == 0)
    {
        return cmd_rc_role_assign_internal(cmd, dir_cfg, role, 0);   
    }           
    return "Argument must be Role or Number"; 

}


static const command_rec rsbac_cmds[] = {
    { "JailDir", cmd_jail_dir, NULL, RSRC_CONF, TAKE1, "path to a new root directory"},
    { "RsbacJailAddr", cmd_jail_addr, NULL, RSRC_CONF, TAKE1, "limit to IP address"},
    { "RsbacJailFlags", cmd_jail_flags, NULL, RSRC_CONF, RAW_ARGS, "set restrictions flags"},
    { "RcRole", cmd_rsbac_role_assign, NULL, ACCESS_CONF, TAKE2, "assign role per directory"},
    { NULL }
};


module MODULE_VAR_EXPORT rsbac_module = {
    STANDARD_MODULE_STUFF,
    mod_rsbac_init,
    rsbac_create_dir_config,			/* create per-dir    config structures */
    merge_rsbac_dir_configs,		        /* merge  per-dir    config structures */
    rsbac_create_srv_config,   /* create per-server config structures */
    NULL,                       /* merge  per-server config structures */
    rsbac_cmds,                   /* table of config file commands       */
    NULL,                       /* [#8] MIME-typed-dispatched handlers */
    NULL,                       /* [#1] URI to filename translation    */
    NULL,                       /* [#4] validate user id from request  */
    NULL,                       /* [#5] check if the user is ok _here_ */
    NULL,                       /* [#3] check access by host address   */
    NULL,                       /* [#6] determine MIME type            */
    role_ct,	                /* [#7] pre-run fixups                 */
    NULL,                       /* [#9] log a transaction              */
    NULL,                       /* [#2] header parser                  */
    NULL,                       /* child_init                          */
    NULL,                       /* child_exit                          */
    NULL                        /* [#0] post read-request              */
};

