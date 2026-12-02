local core    = require("apisix.core")
local ngx     = ngx
local re_find = ngx.re.find
local re_match  = ngx.re.match
local re_gmatch = ngx.re.gmatch
local re_gsub   = ngx.re.gsub
local type, pairs, ipairs = type, pairs, ipairs
local tostring, tonumber  = tostring, tonumber
local concat = table.concat

local plugin_name = "sqli-body-guard"

local schema = {
    type = "object",
    properties = {
        rules_file       = { type = "string" },   -- optional: external JSON; if absent the embedded rules are used
        paranoia_level   = { type = "integer", minimum = 1, maximum = 4, default = 2 },
        threshold        = { type = "integer", minimum = 1, default = 5 },
        mode             = { type = "string", enum = { "block", "detect" }, default = "block" },
        inspect_names    = { type = "boolean", default = true },
        unsupported_body = { type = "string", enum = { "reject", "allow" }, default = "reject" },
        max_body_size    = { type = "integer", minimum = 1, default = 262144 },
        max_value_length = { type = "integer", minimum = 1, default = 8192 },
        max_values       = { type = "integer", minimum = 1, default = 500 },
        max_depth        = { type = "integer", minimum = 1, default = 20 },
        methods          = { type = "array", items = { type = "string" },
                             default = { "POST", "PUT", "PATCH", "DELETE" } },
    },
}

local _M = {
    version  = 0.1,
    priority = 7000,     -- below coraza-filter (7999), above jwt-auth (2510)
    name     = plugin_name,
    schema   = schema,
}

function _M.check_schema(conf)
    return core.schema.check(schema, conf)
end

---------------------------------------------------------------------------
-- rules (generated from the CRS REQUEST-942 file by gen_sqli_rules.py)
---------------------------------------------------------------------------
-- Filled in by build_embedded.py (rules are generated from the CRS REQUEST-942 file).
-- When empty, set "rules_file" in the plugin config to load them from a JSON file instead.
local EMBEDDED_JSON = [=[{"source":"REQUEST-942-APPLICATION-ATTACK-SQLI.conf","rules":[{"id":"942140","pl":1,"score":5,"msg":"SQL Injection Attack: Common DB Names Detected","t":["none","urlDecodeUni"],"re":"(?i)\\b(?:d(?:atabas|b_nam)e[^0-9A-Z_a-z]*\\(|(?:information_schema|m(?:aster\\.\\.sysdatabases|s(?:db|ys(?:ac(?:cess(?:objects|storage|xml)|es)|modules2?|(?:object|querie|relationship)s))|ysql\\.db)|northwind|pg_(?:catalog|toast)|tempdb)\\b|s(?:chema(?:_name\\b|[^0-9A-Z_a-z]*\\()|(?:qlite_(?:temp_)?master|ys(?:aux|\\.database_name))\\b))"},{"id":"942151","pl":1,"score":5,"msg":"SQL Injection Attack: SQL function name detected","t":["none","urlDecodeUni"],"re":"(?i)\\b(?:a(?:dd(?:dat|tim)e|es_(?:de|en)crypt|s(?:cii(?:str)?|in)|tan2?)|b(?:enchmark|i(?:n_to_num|t_(?:and|count|length|x?or)))|c(?:har(?:acter)?_length|iel(?:ing)?|o(?:alesce|ercibility|llation|(?:mpres)?s|n(?:cat(?:_ws)?|nection_id|v(?:ert_tz)?)|t)|r32|ur(?:(?:dat|tim)e|rent_(?:date|setting|time(?:stamp)?|user)))|d(?:a(?:t(?:abase(?:_to_xml)?|e(?:_(?:add|format|sub)|diff))|y(?:name|of(?:month|week|year)))|count|e(?:code|s_(?:de|en)crypt)|ump)|e(?:n(?:c(?:ode|rypt)|ds_?with)|x(?:p(?:ort_set)?|tract(?:value)?))|f(?:i(?:el|n)d_in_set|ound_rows|rom_(?:base64|days|unixtime))|g(?:e(?:ometrycollection|t(?:_(?:format|lock)|pgusername))|(?:r(?:eates|oup_conca)|tid_subse)t)|hex(?:toraw)?|i(?:fnull|n(?:et6?_(?:aton|ntoa)|s(?:ert|tr)|terval)|s(?:_(?:(?:free|used)_lock|ipv(?:4(?:_(?:compat|mapped))?|6)|n(?:ot(?:_null)?|ull)|superuser)|null))|json(?:_(?:a(?:gg|rray(?:_(?:elements(?:_text)?|length))?)|build_(?:array|object)|e(?:ac|xtract_pat)h(?:_text)?|object(?:_(?:agg|keys))?|populate_record(?:set)?|strip_nulls|t(?:o_record(?:set)?|ypeof))|b(?:_(?:array(?:_(?:elements(?:_text)?|length))?|build_(?:array|object)|e(?:ac|xtract_pat)h(?:_text)?|insert|object(?:_(?:agg|keys))?|p(?:ath_(?:(?:exists|match)(?:_tz)?|query(?:_(?:(?:array|first)(?:_tz)?|tz))?)|opulate_record(?:set)?|retty)|s(?:et(?:_lax)?|trip_nulls)|t(?:o_record(?:set)?|ypeof)))?|path)?|l(?:ast_(?:day|inser_id)|case|east|i(?:kely|nestring)|o(?:_(?:from_bytea|put)|ad_file|ca(?:ltimestamp|te)|g(?:10|2))|pad|trim)|m(?:a(?:ke(?:_set|date)|ster_pos_wait)|d5|i(?:crosecon)?d|onthname|ulti(?:linestring|po(?:int|lygon)))|n(?:ame_const|ot_in|ullif)|o(?:ct(?:et_length)?|(?:ld_passwo)?rd)|p(?:eriod_(?:add|diff)|g_(?:client_encoding|(?:databas|read_fil)e|l(?:argeobject|s_dir)|sleep|user)|o(?:lygon|w)|rocedure_analyse)|qu(?:ery_to_xml|ote)|r(?:a(?:dians|nd|wtohex)|elease_lock|ow_(?:count|to_json)|pad|trim)|s(?:chema|e(?:c_to_time|ssion_user)|ha[12]?|in|oundex|q(?:lite_(?:compileoption_(?:get|used)|source_id)|rt)|t(?:arts_?with|d(?:dev_(?:po|sam)p)?|r(?:_to_date|cmp))|ub(?:(?:dat|tim)e|str(?:ing(?:_index)?)?)|ys(?:date|tem_user))|t(?:ime(?:_(?:format|to_sec)|diff|stamp(?:add|diff)?)|o(?:_(?:base64|jsonb?)|n?char|(?:day|second)s)|r(?:im|uncate))|u(?:case|n(?:compress(?:ed_length)?|hex|i(?:str|x_timestamp))|(?:pdatexm|se_json_nul)l|tc_(?:date|time(?:stamp)?)|uid(?:_short)?)|var(?:_(?:po|sam)p|iance)|we(?:ek(?:day|ofyear)|ight_string)|xmltype|yearweek)[^0-9A-Z_a-z]*\\("},{"id":"942160","pl":1,"score":5,"msg":"Detects blind sqli tests using sleep() or benchmark()","t":["none","urlDecodeUni","replaceComments"],"re":"(?i:sleep\\(\\s*?\\d*?\\s*?\\)|benchmark\\(.*?\\,.*?\\))"},{"id":"942170","pl":1,"score":5,"msg":"Detects SQL benchmark and sleep injection attempts including conditional queries","t":["none","urlDecodeUni"],"re":"(?i)(?:select|;)[\\s\\x0b]+(?:benchmark|if|sleep)[\\s\\x0b]*?\\([\\s\\x0b]*?\\(?[\\s\\x0b]*?[0-9A-Z_a-z]+"},{"id":"942190","pl":1,"score":5,"msg":"Detects MSSQL code execution and information gathering attempts","t":["none","urlDecodeUni","removeCommentsChar"],"re":"(?i)[\"'`](?:[\\s\\x0b]*![\\s\\x0b]*[\"'0-9A-Z_-z]|;?[\\s\\x0b]*(?:having|select|union\\b[\\s\\x0b]*(?:all|(?:distin|sele)ct))\\b[\\s\\x0b]*[^\\s\\x0b])|\\b(?:(?:(?:c(?:onnection_id|urrent_user)|database|schema|user)[\\s\\x0b]*?|select.*?[0-9A-Z_a-z]?user)\\(|exec(?:ute)?[\\s\\x0b]+master\\.|from[^0-9A-Z_a-z]+information_schema[^0-9A-Z_a-z]|into[\\s\\x0b\\+]+(?:dump|out)file[\\s\\x0b]*?[\"'`]|union(?:[\\s\\x0b]select[\\s\\x0b]@|[\\s\\x0b\\(0-9A-Z_a-z]*?select))|[\\s\\x0b]*?exec(?:ute)?.*?[^0-9A-Z_a-z]xp_cmdshell|[^0-9A-Z_a-z]iif[\\s\\x0b]*?\\("},{"id":"942220","pl":1,"score":5,"msg":"Looking for integer overflow attacks, these are taken from skipfish, except 2.2.2250738585072011e-308 is the \\\"magic number\\\" crash","t":["none","urlDecodeUni"],"re":"^(?i:-0000023456|4294967295|4294967296|2147483648|2147483647|0000012345|-2147483648|-2147483649|0000023456|2.2250738585072007e-308|2.2250738585072011e-308|1e309)$"},{"id":"942230","pl":1,"score":5,"msg":"Detects conditional SQL injection attempts","t":["none","urlDecodeUni"],"re":"(?i)[\\s\\x0b\\(\\)]case[\\s\\x0b]+when.*?then|\\)[\\s\\x0b]*?like[\\s\\x0b]*?\\(|select.*?having[\\s\\x0b]*?[^\\s\\x0b]+[\\s\\x0b]*?[^\\s\\x0b0-9A-Z_a-z]|if[\\s\\x0b]?\\([0-9A-Z_a-z]+[\\s\\x0b]*?[<->~]"},{"id":"942240","pl":1,"score":5,"msg":"Detects MySQL charset switch and MSSQL DoS attempts","t":["none","urlDecodeUni"],"re":"(?i)alter[\\s\\x0b]*?[0-9A-Z_a-z]+.*?char(?:acter)?[\\s\\x0b]+set[\\s\\x0b]+[0-9A-Z_a-z]+|[\"'`](?:;*?[\\s\\x0b]*?waitfor[\\s\\x0b]+(?:time|delay)[\\s\\x0b]+[\"'`]|;.*?:[\\s\\x0b]*?goto)"},{"id":"942250","pl":1,"score":5,"msg":"Detects MATCH AGAINST, MERGE and EXECUTE IMMEDIATE injections","t":["none","urlDecodeUni"],"re":"(?i:merge.*?using\\s*?\\(|execute\\s*?immediate\\s*?[\"'`]|match\\s*?[\\w(),+-]+\\s*?against\\s*?\\()"},{"id":"942270","pl":1,"score":5,"msg":"Looking for basic sql injection. Common attack string for mysql, oracle and others","t":["none","urlDecodeUni"],"re":"(?i)union.*?select.*?from"},{"id":"942280","pl":1,"score":5,"msg":"Detects Postgres pg_sleep injection, waitfor delay attacks and database shutdown attempts","t":["none","urlDecodeUni"],"re":"(?i)select[\\s\\x0b]*?pg_sleep|waitfor[\\s\\x0b]*?delay[\\s\\x0b]?[\"'`]+[\\s\\x0b]?[0-9]|;[\\s\\x0b]*?shutdown[\\s\\x0b]*?(?:[#;\\{]|/\\*|--)"},{"id":"942290","pl":1,"score":5,"msg":"Finds basic MongoDB SQL injection attempts","t":["none","urlDecodeUni"],"re":"(?i)\\[?\\$(?:n(?:e|in?|o[rt])|e(?:q|xists|lemMatch)|l(?:te?|ike)|mod|a(?:ll|nd)|(?:s(?:iz|lic)|wher)e|t(?:ype|ext)|x?or|div|between|regex|jsonSchema)\\]?"},{"id":"942320","pl":1,"score":5,"msg":"Detects MySQL and PostgreSQL stored procedure/function injections","t":["none","urlDecodeUni"],"re":"(?i)create[\\s\\x0b]+(?:function|procedure)[\\s\\x0b]*?[0-9A-Z_a-z]+[\\s\\x0b]*?\\([\\s\\x0b]*?\\)[\\s\\x0b]*?-|d(?:eclare[^0-9A-Z_a-z]+[#@][\\s\\x0b]*?[0-9A-Z_a-z]+|iv[\\s\\x0b]*?\\([\\+\\-]*[\\s\\x0b\\.0-9]+,[\\+\\-]*[\\s\\x0b\\.0-9]+\\))|exec[\\s\\x0b]*?\\([\\s\\x0b]*?@|(?:lo_(?:impor|ge)t|procedure[\\s\\x0b]+analyse)[\\s\\x0b]*?\\(|;[\\s\\x0b]*?(?:declare|open)[\\s\\x0b]+[\\-0-9A-Z_a-z]+|::(?:b(?:igint|ool)|double[\\s\\x0b]+precision|int(?:eger)?|numeric|oid|real|(?:tex|smallin)t)"},{"id":"942350","pl":1,"score":5,"msg":"Detects MySQL UDF injection and other data/structure manipulation attempts","t":["none","urlDecodeUni"],"re":"(?i)create[\\s\\x0b]+function[\\s\\x0b].+[\\s\\x0b]returns|;[\\s\\x0b]*?(?:alter|(?:(?:cre|trunc|upd)at|renam)e|d(?:e(?:lete|sc)|rop)|(?:inser|selec)t|load)\\b[\\s\\x0b]*?[\\(\\[]?[0-9A-Z_a-z]{2,}"},{"id":"942360","pl":1,"score":5,"msg":"Detects concatenated basic SQL injection and SQLLFI attempts","t":["none","urlDecodeUni"],"re":"(?i)\\b(?:(?:alter|(?:(?:cre|trunc|upd)at|renam)e|de(?:lete|sc)|(?:inser|selec)t|load)[\\s\\x0b]+(?:char|group_concat|load_file)\\b[\\s\\x0b]*\\(?|end[\\s\\x0b]*?\\);)|[\\s\\x0b\\(]load_file[\\s\\x0b]*?\\(|[\"'`][\\s\\x0b]+regexp[^0-9A-Z_a-z]|[\"'0-9A-Z_-z][\\s\\x0b]+as\\b[\\s\\x0b]*[\"'0-9A-Z_-z]+[\\s\\x0b]*\\bfrom|^[^A-Z_a-z]+[\\s\\x0b]*?(?:(?:(?:(?:cre|trunc)at|renam)e|d(?:e(?:lete|sc)|rop)|(?:inser|selec)t|load)[\\s\\x0b]+[0-9A-Z_a-z]+|u(?:pdate[\\s\\x0b]+[0-9A-Z_a-z]+|nion[\\s\\x0b]*(?:all|(?:sele|distin)ct)\\b)|alter[\\s\\x0b]*(?:a(?:(?:ggregat|pplication[\\s\\x0b]*rol)e|s(?:sembl|ymmetric[\\s\\x0b]*ke)y|u(?:dit|thorization)|vailability[\\s\\x0b]*group)|b(?:roker[\\s\\x0b]*priority|ufferpool)|c(?:ertificate|luster|o(?:l(?:latio|um)|nversio)n|r(?:edential|yptographic[\\s\\x0b]*provider))|d(?:atabase|efault|i(?:mension|skgroup)|omain)|e(?:(?:ndpoi|ve)nt|xte(?:nsion|rnal))|f(?:lashback|oreign|u(?:lltext|nction))|hi(?:erarchy|stogram)|group|in(?:dex(?:type)?|memory|stance)|java|l(?:a(?:ngua|r)ge|ibrary|o(?:ckdown|g(?:file[\\s\\x0b]*group|in)))|m(?:a(?:s(?:k|ter[\\s\\x0b]*key)|terialized)|e(?:ssage[\\s\\x0b]*type|thod)|odule)|(?:nicknam|queu)e|o(?:perator|utline)|p(?:a(?:ckage|rtition)|ermission|ro(?:cedur|fil)e)|r(?:e(?:mot|sourc)e|o(?:l(?:e|lback)|ute))|s(?:chema|e(?:arch|curity|rv(?:er|ice)|quence|ssion)|y(?:mmetric[\\s\\x0b]*key|nonym)|togroup)|t(?:able(?:space)?|ext|hreshold|r(?:igger|usted)|ype)|us(?:age|er)|view|w(?:ork(?:load)?|rapper)|x(?:ml[\\s\\x0b]*schema|srobject))\\b)"},{"id":"942500","pl":1,"score":5,"msg":"MySQL in-line comment detected","t":["none","urlDecodeUni"],"re":"(?i)/\\*[\\s\\x0b]*?[!\\+](?:[\\s\\x0b\\(\\)\\-0-9=A-Z_a-z]+)?\\*/","multi":true},{"id":"942540","pl":1,"score":5,"msg":"SQL Authentication bypass (split query)","t":["none","urlDecodeUni","replaceComments"],"re":"^(?:[^']*'|[^\"]*\"|[^`]*`)[\\s\\x0b]*;"},{"id":"942560","pl":1,"score":5,"msg":"MySQL Scientific Notation payload detected","t":["none","urlDecodeUni","replaceComments"],"re":"(?i)1\\.e[\\(\\),]"},{"id":"942550","pl":1,"score":5,"msg":"JSON-Based SQL Injection","t":["none","urlDecodeUni","lowercase","removeWhitespace"],"re":"[\"'`][\\[\\{].*[\\]\\}][\"'`].*(::.*jsonb?)?.*(?:(?:@|->?)>|<@|\\?[&\\|]?|#>>?|[<>]|<-)|(?:(?:@|->?)>|<@|\\?[&\\|]?|#>>?|[<>]|<-)[\"'`][\\[\\{].*[\\]\\}][\"'`]|json_extract.*\\(.*\\)"},{"id":"942120","pl":2,"score":5,"msg":"SQL Injection Attack: SQL Operator Detected","t":["none","utf8toUnicode","urlDecodeUni"],"re":"(?i)[!=]=|&&|\\|\\||->|>[=>]|<(?:[<=]|>(?:[\\s\\x0b]+binary)?)|\\b(?:(?:xor|r(?:egexp|like)|i(?:snull|like)|notnull)\\b|collate(?:[^0-9A-Z_a-z]*?(?:U&)?[\"'`]|[^0-9A-Z_a-z]+(?:(?:binary|nocase|rtrim)\\b|[0-9A-Z_a-z]*?_))|(?:likel(?:ihood|y)|unlikely)[\\s\\x0b]*\\()|r(?:egexp|like)[\\s\\x0b]+binary|not[\\s\\x0b]+between[\\s\\x0b]+(?:0[\\s\\x0b]+and|(?:'[^']*'|\"[^\"]*\")[\\s\\x0b]+and[\\s\\x0b]+(?:'[^']*'|\"[^\"]*\"))|is[\\s\\x0b]+null|like[\\s\\x0b]+(?:null|[0-9A-Z_a-z]+[\\s\\x0b]+escape\\b)|(?:^|[^0-9A-Z_a-z])in[\\s\\x0b\\+]*\\([\\s\\x0b\"0-9]+[^\\(\\)]*\\)|[!<->][\\s\\x0b]*all\\b"},{"id":"942130","pl":2,"score":5,"msg":"SQL Injection Attack: SQL Boolean-based attack detected","t":["none","urlDecodeUni","replaceComments"],"re":"(?i)[\\s\\x0b\"'-\\)`]*?\\b([0-9A-Z_a-z]+)\\b[\\s\\x0b\"'-\\)`]*?(?:=|<=>|(?:sounds[\\s\\x0b]+)?like|glob|r(?:like|egexp))[\\s\\x0b\"'-\\)`]*?\\b([0-9A-Z_a-z]+)\\b","chain":{"op":"groups_equal"}},{"id":"942131","pl":2,"score":5,"msg":"SQL Injection Attack: SQL Boolean-based attack detected","t":["none","urlDecodeUni","replaceComments"],"re":"(?i)[\\s\\x0b\"'-\\)`]*?\\b([0-9A-Z_a-z]+)\\b[\\s\\x0b\"'-\\)`]*?(?:![<->]|<[=>]?|>=?|\\^|is[\\s\\x0b]+not|not[\\s\\x0b]+(?:like|r(?:like|egexp)))[\\s\\x0b\"'-\\)`]*?\\b([0-9A-Z_a-z]+)\\b","multi":true,"chain":{"op":"groups_differ"}},{"id":"942150","pl":2,"score":5,"msg":"SQL Injection Attack: SQL function name detected","t":["none","urlDecodeUni"],"re":"(?i)\\b(?:json(?:_[0-9A-Z_a-z]+)?|a(?:bs|(?:cos|sin)h?|tan[2h]?|vg)|c(?:eil(?:ing)?|h(?:a(?:nges|r(?:set)?)|r)|o(?:alesce|sh?|unt)|ast)|d(?:e(?:grees|fault)|a(?:te|y))|exp|f(?:loor(?:avg)?|ormat|ield)|g(?:lob|roup_concat)|h(?:ex|our)|i(?:f(?:null)?|if|n(?:str)?)|l(?:ast(?:_insert_rowid)?|ength|ike(?:l(?:ihood|y))?|n|o(?:ad_extension|g(?:10|2)?|wer(?:pi)?|cal)|trim)|m(?:ax|in(?:ute)?|o(?:d|nth))|n(?:ullif|ow)|p(?:i|ow(?:er)?|rintf|assword)|quote|r(?:a(?:dians|ndom(?:blob)?)|e(?:p(?:lace|eat)|verse)|ound|trim|ight)|s(?:i(?:gn|nh?)|oundex|q(?:lite_(?:compileoption_(?:get|used)|offset|source_id|version)|rt)|u(?:bstr(?:ing)?|m)|econd|leep)|t(?:anh?|otal(?:_changes)?|r(?:im|unc)|ypeof|ime)|u(?:n(?:icode|likely)|(?:pp|s)er)|zeroblob|bin|v(?:alues|ersion)|week|year)[^0-9A-Z_a-z]*\\("},{"id":"942180","pl":2,"score":5,"msg":"Detects basic SQL authentication bypass attempts 1/3","t":["none","urlDecodeUni"],"re":"(?i)(?:/\\*)+[\"'`]+[\\s\\x0b]?(?:--|[#\\{]|/\\*)?|[\"'`](?:[\\s\\x0b]*(?:(?:x?or|and|div|like|between)[\\s\\x0b\\-0-9A-Z_a-z]+[\\(\\)\\+-\\-<->][\\s\\x0b]*[\"'0-9`]|[!=\\|](?:[\\s\\x0b!\\+\\-0-9=]+.*?[\"'\\(`].*?|[\\s\\x0b!0-9=]+.*?[0-9]+)$|(?:like|print)[^0-9A-Z_a-z]+[\"'\\(0-9A-Z_-z]|;)|(?:[<>~]+|[\\s\\x0b]*[^\\s\\x0b0-9A-Z_a-z]?=[\\s\\x0b]*|[^0-9A-Z_a-z]*?[\\+=]+[^0-9A-Z_a-z]*?)[\"'`])|[0-9][\"'`][\\s\\x0b]+[\"'`][\\s\\x0b]+[0-9]|^admin[\\s\\x0b]*?[\"'`]|[\\s\\x0b\"'\\(`][\\s\\x0b]*?glob[^0-9A-Z_a-z]+[\"'\\(0-9A-Z_-z]|[\\s\\x0b]is[\\s\\x0b]*?0[^0-9A-Z_a-z]|where[\\s\\x0b][\\s\\x0b,-\\.0-9A-Z_a-z]+[\\s\\x0b]="},{"id":"942200","pl":2,"score":5,"msg":"Detects MySQL comment-/space-obfuscated injections and backtick termination","t":["none","urlDecodeUni"],"re":"(?i),.*?[\"'\\)0-9`-f][\"'`](?:[\"'`].*?[\"'`]|(?:\\r?\\n)?\\z|[^\"'`]+)|[^0-9A-Z_a-z]select.+[^0-9A-Z_a-z]*?from|(?:alter|(?:(?:cre|trunc|upd)at|renam)e|d(?:e(?:lete|sc)|rop)|(?:inser|selec)t|load)[\\s\\x0b]*?\\([\\s\\x0b]*?space[\\s\\x0b]*?\\("},{"id":"942210","pl":2,"score":5,"msg":"Detects chained SQL injection attempts 1/2","t":["none","urlDecodeUni"],"re":"(?i)(?:&&|\\|\\||and|between|div|like|n(?:and|ot)|(?:xx?)?or)[\\s\\x0b\\(]+[0-9A-Z_a-z]+[\\s\\x0b\\)]*?[!\\+=]+[\\s\\x0b0-9]*?[\"'-\\)=`]|[0-9](?:[\\s\\x0b]*?(?:and|between|div|like|x?or)[\\s\\x0b]*?[0-9]+[\\s\\x0b]*?[\\+\\-]|[\\s\\x0b]+group[\\s\\x0b]+by.+\\()|/[0-9A-Z_a-z]+;?[\\s\\x0b]+(?:and|between|div|having|like|x?or|select)[^0-9A-Z_a-z]|(?:[#;]|--)[\\s\\x0b]*?(?:alter|drop|(?:insert|update)[\\s\\x0b]*?[0-9A-Z_a-z]{2,})|@.+=[\\s\\x0b]*?\\([\\s\\x0b]*?select|[^0-9A-Z_a-z]SET[\\s\\x0b]*?@[0-9A-Z_a-z]+"},{"id":"942260","pl":2,"score":5,"msg":"Detects basic SQL authentication bypass attempts 2/3","t":["none","urlDecodeUni"],"re":"(?i)[\"'`][\\s\\x0b]*?(?:(?:and|n(?:and|ot)|(?:xx?)?or|div|like|between|\\|\\||&&)[\\s\\x0b]+[\\s\\x0b0-9A-Z_a-z]+=[\\s\\x0b]*?[0-9A-Z_a-z]+[\\s\\x0b]*?having[\\s\\x0b]+|like[^0-9A-Z_a-z]*?[\"'0-9`])|[0-9A-Z_a-z][\\s\\x0b]+like[\\s\\x0b]+[\"'`]|like[\\s\\x0b]*?[\"'`]%|select[\\s\\x0b]+?[\\s\\x0b\"'-\\),-\\.0-9A-\\[\\]_-z]+from[\\s\\x0b]+"},{"id":"942300","pl":2,"score":5,"msg":"Detects MySQL comments, conditions and ch(a)r injections","t":["none","urlDecodeUni"],"re":"(?i)\\)[\\s\\x0b]*?when[\\s\\x0b]*?[0-9]+[\\s\\x0b]*?then|[\"'`][\\s\\x0b]*?(?:[#\\{]|--)|/\\*![\\s\\x0b]?[0-9]+|\\b(?:(?:binary|cha?r)[\\s\\x0b]*?\\([\\s\\x0b]*?[0-9]|(?:and|n(?:and|ot)|(?:xx?)?or|div|like|between|r(?:egexp|like))[\\s\\x0b]+[0-9A-Z_a-z]+\\()|(?:\\|\\||&&)[\\s\\x0b]*?[0-9A-Z_a-z]+\\("},{"id":"942310","pl":2,"score":5,"msg":"Detects chained SQL injection attempts 2/2","t":["none","urlDecodeUni"],"re":"(?i)(?:\\([\\s\\x0b]*?select[\\s\\x0b]*?[0-9A-Z_a-z]+|coalesce|order[\\s\\x0b]+by[\\s\\x0b]+if[0-9A-Z_a-z]*?)[\\s\\x0b]*?\\(|\\*/from|\\+[\\s\\x0b]*?[0-9]+[\\s\\x0b]*?\\+[\\s\\x0b]*?@|[0-9A-Z_a-z][\"'`][\\s\\x0b]*?(?:(?:[\\+\\-=@\\|]+[\\s\\x0b]+?)+|[\\+\\-=@\\|]+)[\\(0-9]|@@[0-9A-Z_a-z]+[\\s\\x0b]*?[^\\s\\x0b0-9A-Z_a-z]|[^0-9A-Z_a-z]!+[\"'`][0-9A-Z_a-z]|[\"'`](?:;[\\s\\x0b]*?(?:if|while|begin)|[\\s\\x0b0-9]+=[\\s\\x0b]*?[0-9])|[\\s\\x0b\\(]+case[0-9]*?[^0-9A-Z_a-z].+[tw]hen[\\s\\x0b\\(]"},{"id":"942330","pl":2,"score":5,"msg":"Detects classic SQL injection probings 1/3","t":["none","urlDecodeUni"],"re":"(?i)[\"'`][\\s\\x0b]*?\\b(?:x?or|div|like|between|and)\\b[\\s\\x0b]*?[\"'`]?[0-9]|\\x5cx(?:2[37]|3d)|^(?:.?[\"'`]$|[\"'\\x5c`]*?(?:[\"'0-9`]+|[^\"'`]+[\"'`])[\\s\\x0b]*?\\b(?:and|n(?:and|ot)|(?:xx?)?or|div|like|between|\\|\\||&&)\\b[\\s\\x0b]*?[\"'0-9A-Z_-z][!&\\(\\)\\+-\\.@])|[^\\s\\x0b0-9A-Z_a-z][0-9A-Z_a-z]+[\\s\\x0b]*?[\\-\\|][\\s\\x0b]*?[\"'`][\\s\\x0b]*?[0-9A-Z_a-z]|@(?:[0-9A-Z_a-z]+[\\s\\x0b]+(?:and|x?or|div|like|between)\\b[\\s\\x0b]*?[\"'0-9`]+|[\\-0-9A-Z_a-z]+[\\s\\x0b](?:and|x?or|div|like|between)\\b[\\s\\x0b]*?[^\\s\\x0b0-9A-Z_a-z])|[^\\s\\x0b0-:A-Z_a-z][\\s\\x0b]*?[0-9][^0-9A-Z_a-z]+[^\\s\\x0b0-9A-Z_a-z][\\s\\x0b]*?[\"'`].|[^0-9A-Z_a-z]information_schema|table_name[^0-9A-Z_a-z]"},{"id":"942340","pl":2,"score":5,"msg":"Detects basic SQL authentication bypass attempts 3/3","t":["none","urlDecodeUni"],"re":"(?i)in[\\s\\x0b]*?\\(+[\\s\\x0b]*?select|(?:(?:N?AND|X?X?OR|DIV|LIKE|BETWEEN|NOT)[\\s\\x0b]+|(?:\\|\\||&&)[\\s\\x0b]*)[\\s\\x0b\\+0-9A-Z_a-z]+(?:regexp[\\s\\x0b]*?\\(|sounds[\\s\\x0b]+like[\\s\\x0b]*?[\"'`]|[0-9=]+x)|[\"'`](?:[\\s\\x0b]*?(?:[0-9][\\s\\x0b]*?(?:--|#)|is[\\s\\x0b]*?(?:[0-9].+[\"'`]?[0-9A-Z_a-z]|[\\.0-9]+[\\s\\x0b]*?[^0-9A-Z_a-z].*?[\"'`]))|[%&<->\\^]+[0-9][\\s\\x0b]*?(?:=|x?or|div|like|between|and)|(?:[^0-9A-Z_a-z]+[\\+\\-0-9A-Z_a-z]+[\\s\\x0b]*?=[\\s\\x0b]*?[0-9][^0-9A-Z_a-z]+|\\|?[\\-0-9A-Z_a-z]{3,}[^\\s\\x0b,\\.0-9A-Z_a-z]+)[\"'`]|[\\s\\x0b]*(?:(?:N?AND|X?X?OR|DIV|LIKE|BETWEEN|NOT)[\\s\\x0b]+|(?:\\|\\||&&)[\\s\\x0b]*)(?:array[\\s\\x0b]*\\[|[0-9A-Z_a-z]+(?:[\\s\\x0b]*!?~|[\\s\\x0b]+(?:not[\\s\\x0b]+)?similar[\\s\\x0b]+to[\\s\\x0b]+)|(?:tru|fals)e\\b))|\\bexcept[\\s\\x0b]+(?:select\\b|values[\\s\\x0b]*?\\()"},{"id":"942361","pl":2,"score":5,"msg":"Detects basic SQL injection based on keyword alter or union","t":["none","urlDecodeUni"],"re":"(?i:^[\\W\\d]+\\s*?(?:alter|union)\\b)"},{"id":"942362","pl":2,"score":5,"msg":"Detects concatenated basic SQL injection and SQLLFI attempts","t":["none","urlDecodeUni"],"re":"(?i)(?:alter|(?:(?:cre|trunc|upd)at|renam)e|de(?:lete|sc)|(?:inser|selec)t|load)[\\s\\x0b]+(?:char|group_concat|load_file)[\\s\\x0b]?\\(?|end[\\s\\x0b]*?\\);|[\\s\\x0b\\(]load_file[\\s\\x0b]*?\\(|[\"'`][\\s\\x0b]+regexp[^0-9A-Z_a-z]|[^A-Z_a-z][\\s\\x0b]+as\\b[\\s\\x0b]*[\"'0-9A-Z_-z]+[\\s\\x0b]*\\bfrom|^[^A-Z_a-z]+[\\s\\x0b]*?(?:create[\\s\\x0b]+[0-9A-Z_a-z]+|(?:d(?:e(?:lete|sc)|rop)|(?:inser|selec)t|load|(?:renam|truncat)e|u(?:pdate|nion[\\s\\x0b]*(?:all|(?:sele|distin)ct))|alter[\\s\\x0b]*(?:a(?:(?:ggregat|pplication[\\s\\x0b]*rol)e|s(?:sembl|ymmetric[\\s\\x0b]*ke)y|u(?:dit|thorization)|vailability[\\s\\x0b]*group)|b(?:roker[\\s\\x0b]*priority|ufferpool)|c(?:ertificate|luster|o(?:l(?:latio|um)|nversio)n|r(?:edential|yptographic[\\s\\x0b]*provider))|d(?:atabase|efault|i(?:mension|skgroup)|omain)|e(?:(?:ndpoi|ve)nt|xte(?:nsion|rnal))|f(?:lashback|oreign|u(?:lltext|nction))|hi(?:erarchy|stogram)|group|in(?:dex(?:type)?|memory|stance)|java|l(?:a(?:ngua|r)ge|ibrary|o(?:ckdown|g(?:file[\\s\\x0b]*group|in)))|m(?:a(?:s(?:k|ter[\\s\\x0b]*key)|terialized)|e(?:ssage[\\s\\x0b]*type|thod)|odule)|(?:nicknam|queu)e|o(?:perator|utline)|p(?:a(?:ckage|rtition)|ermission|ro(?:cedur|fil)e)|r(?:e(?:mot|sourc)e|o(?:l(?:e|lback)|ute))|s(?:chema|e(?:arch|curity|rv(?:er|ice)|quence|ssion)|y(?:mmetric[\\s\\x0b]*key|nonym)|togroup)|t(?:able(?:space)?|ext|hreshold|r(?:igger|usted)|ype)|us(?:age|er)|view|w(?:ork(?:load)?|rapper)|x(?:ml[\\s\\x0b]*schema|srobject)))\\b)"},{"id":"942370","pl":2,"score":5,"msg":"Detects classic SQL injection probings 2/3","t":["none","urlDecodeUni"],"re":"(?i)[\"'`](?:[\\s\\x0b]*?(?:(?:\\*.+(?:x?or|div|like|between|(?:an|i)d)[^0-9A-Z_a-z]*?[\"'`]|(?:x?or|div|like|between|and)[\\s\\x0b][^0-9]+[\\-0-9A-Z_a-z]+.*?)[0-9]|[^\\s\\x0b0-9\\?A-Z_a-z]+[\\s\\x0b]*?[^\\s\\x0b0-9A-Z_a-z]+[\\s\\x0b]*?[\"'`]|[^\\s\\x0b0-9A-Z_a-z]+[\\s\\x0b]*?[^A-Z_a-z].*?(?:#|--))|.*?\\*[\\s\\x0b]*?[0-9])|\\^[\"'`]|[%\\(-\\+\\-<>][\\-0-9A-Z_a-z]+[^\\s\\x0b0-9A-Z_a-z]+[\"'`][^,]"},{"id":"942380","pl":2,"score":5,"msg":"SQL Injection Attack","t":["none","urlDecodeUni"],"re":"(?i)\\b(?:having\\b(?:[\\s\\x0b]+(?:[0-9]{1,10}|'[^=]{1,10}')[\\s\\x0b]*?[<->]| ?(?:[0-9]{1,10} ?[<->]+|[\"'][^=]{1,10}[ \"'<-\\?\\[]+))|ex(?:ecute(?:\\(|[\\s\\x0b]{1,5}[\\$\\.0-9A-Z_a-z]{1,5}[\\s\\x0b]{0,3})|ists[\\s\\x0b]*?\\([\\s\\x0b]*?select\\b)|(?:create[\\s\\x0b]+?table.{0,20}?|like[^0-9A-Z_a-z]*?char[^0-9A-Z_a-z]*?)\\()|select.*?case|from.*?limit|order[\\s\\x0b]by|exists[\\s\\x0b](?:[\\s\\x0b]select|s(?:elect[^\\s\\x0b](?:if(?:null)?[\\s\\x0b]\\(|top|concat)|ystem[\\s\\x0b]\\()|\\bhaving\\b[\\s\\x0b]+[0-9]{1,10}|'[^=]{1,10}')"},{"id":"942390","pl":2,"score":5,"msg":"SQL Injection Attack","t":["none","urlDecodeUni"],"re":"(?i)\\b(?:or\\b(?:[\\s\\x0b]?(?:[0-9]{1,10}|[\"'][^=]{1,10}[\"'])[\\s\\x0b]?[<->]+|[\\s\\x0b]+(?:[0-9]{1,10}|'[^=]{1,10}')(?:[\\s\\x0b]*?[<->])?)|xor\\b[\\s\\x0b]+(?:[0-9]{1,10}|'[^=]{1,10}')(?:[\\s\\x0b]*?[<->])?)|'[\\s\\x0b]+x?or[\\s\\x0b]+.{1,20}[!\\+\\-<->]"},{"id":"942400","pl":2,"score":5,"msg":"SQL Injection Attack","t":["none","urlDecodeUni"],"re":"(?i)\\band\\b(?:[\\s\\x0b]+(?:[0-9]{1,10}[\\s\\x0b]*?[<->]|'[^=]{1,10}')| ?(?:[0-9]{1,10}|[\"'][^=]{1,10}[\"']) ?[<->]+)"},{"id":"942410","pl":2,"score":5,"msg":"SQL Injection Attack","t":["none","urlDecodeUni"],"re":"(?i)\\b(?:a(?:(?:b|co)s|dd(?:dat|tim)e|es_(?:de|en)crypt|s(?:in|cii(?:str)?)|tan2?|vg)|b(?:enchmark|i(?:n(?:_to_num)?|t_(?:and|count|length|x?or)))|c(?:ast|h(?:ar(?:(?:acter)?_length|set)?|r)|iel(?:ing)?|o(?:alesce|ercibility|(?:mpres)?s|n(?:cat(?:_ws)?|nection_id|v(?:ert(?:_tz)?)?)|(?:un)?t)|r32|ur(?:(?:dat|tim)e|rent_(?:date|time(?:stamp)?|user)))|d(?:a(?:t(?:abase|e(?:_(?:add|format|sub)|diff)?)|y(?:name|of(?:month|week|year))?)|count|e(?:code|(?:faul|s_(?:de|en)cryp)t|grees)|ump)|e(?:lt|nc(?:ode|rypt)|x(?:p(?:ort_set)?|tract(?:value)?))|f(?:i(?:eld(?:_in_set)?|nd_in_set)|loor|o(?:rmat|und_rows)|rom_(?:base64|days|unixtime))|g(?:et_(?:format|lock)|r(?:eates|oup_conca)t)|h(?:ex(?:toraw)?|our)|i(?:f(?:null)?|n(?:et6?_(?:aton|ntoa)|s(?:ert|tr)|terval)?|s(?:_(?:(?:free|used)_lock|ipv(?:4(?:_(?:compat|mapped))?|6)|n(?:ot(?:_null)?|ull))|null)?)|l(?:ast(?:_(?:day|insert_id))?|case|e(?:(?:as|f)t|ngth)|n|o(?:ad_file|ca(?:l(?:timestamp)?|te)|g(?:10|2)?|wer)|pad|trim)|m(?:a(?:ke(?:date|_set)|ster_pos_wait|x)|d5|i(?:(?:crosecon)?d|n(?:ute)?)|o(?:d|nth(?:name)?))|n(?:ame_const|o(?:t_in|w)|ullif)|o(?:ct(?:et_length)?|(?:ld_passwo)?rd)|p(?:assword|eriod_(?:add|diff)|g_sleep|i|o(?:sition|w(?:er)?)|rocedure_analyse)|qu(?:arter|ote)|r(?:a(?:dians|nd|wto(?:hex|nhex(?:toraw)?))|e(?:lease_lock|p(?:eat|lace)|verse)|ight|o(?:und|w_count)|pad|trim)|s(?:chema|e(?:c(?:ond|_to_time)|ssion_user)|ha[12]?|ig?n|leep|oundex|pace|qrt|t(?:d(?:dev(?:_(?:po|sam)p)?)?|r(?:cmp|_to_date))|u(?:b(?:(?:dat|tim)e|str(?:ing(?:_index)?)?)|m)|ys(?:date|tem_user))|t(?:an|ime(?:diff|_(?:format|to_sec)|stamp(?:add|diff)?)?|o_(?:base64|n?char|(?:day|second)s)|r(?:im|uncate))|u(?:case|n(?:compress(?:ed_length)?|hex|ix_timestamp)|p(?:datexml|per)|ser|tc_(?:date|time(?:stamp)?)|uid(?:_short)?)|v(?:a(?:lues|r(?:iance|_(?:po|sam)p))|ersion)|we(?:ek(?:day|ofyear)?|ight_string)|xmltype|year(?:week)?)[^0-9A-Z_a-z]*?\\("},{"id":"942470","pl":2,"score":5,"msg":"SQL Injection Attack","t":["none","urlDecodeUni"],"re":"(?i)autonomous_transaction|(?:current_use|n?varcha|tbcreato)r|db(?:a_users|ms_java)|open(?:owa_util|query|rowset)|s(?:p_(?:(?:addextendedpro|sqlexe)c|execute(?:sql)?|help|is_srvrolemember|makewebtask|oacreate|p(?:assword|repare)|replwritetovarbin)|ql_(?:longvarchar|variant))|utl_(?:file|http)|xp_(?:availablemedia|(?:cmdshel|servicecontro)l|dirtree|e(?:numdsn|xecresultset)|filelist|loginconfig|makecab|ntsec(?:_enumdomains)?|reg(?:addmultistring|delete(?:key|value)|enum(?:key|value)s|re(?:ad|movemultistring)|write)|terminate(?:_process)?)"},{"id":"942480","pl":2,"score":5,"msg":"SQL Injection Attack","t":["none","urlDecodeUni"],"re":"(?i)\\b(?:(?:d(?:bms_[0-9A-Z_a-z]+\\.|elete\\b[^0-9A-Z_a-z]*?\\bfrom)|(?:group\\b.*?\\bby\\b.{1,100}?\\bhav|overlay\\b[^0-9A-Z_a-z]*?\\(.*?\\b[^0-9A-Z_a-z]*?plac)ing|in(?:ner\\b[^0-9A-Z_a-z]*?\\bjoin|sert\\b[^0-9A-Z_a-z]*?\\binto|to\\b[^0-9A-Z_a-z]*?\\b(?:dump|out)file)|load\\b[^0-9A-Z_a-z]*?\\bdata\\b.*?\\binfile|s(?:elect\\b.{1,100}?\\b(?:(?:.*?\\bdump\\b.*|(?:count|length)\\b.{1,100}?)\\bfrom|(?:data_typ|from\\b.{1,100}?\\bwher)e|instr|to(?:_(?:cha|numbe)r|p\\b.{1,100}?\\bfrom))|ys_context)|u(?:nion\\b.{1,100}?\\bselect|tl_inaddr))\\b|print\\b[^0-9A-Z_a-z]*?@@)|(?:collation[^0-9A-Z_a-z]*?\\(a|@@version|;[^0-9A-Z_a-z]*?\\b(?:drop|shutdown))\\b|'(?:dbo|msdasql|s(?:a|qloledb))'"},{"id":"942430","pl":2,"score":3,"msg":"Restricted SQL Character Anomaly Detection (args): # of special characters exceeded (12)","t":["none","urlDecodeUni"],"re":"((?:[~!@#\\$%\\^&\\*\\(\\)\\-\\+=\\{\\}\\[\\]\\|:;\"'\u00b4\u2019\u2018`<>][^~!@#\\$%\\^&\\*\\(\\)\\-\\+=\\{\\}\\[\\]\\|:;\"'\u00b4\u2019\u2018`<>]*?){12})"},{"id":"942441","pl":2,"score":5,"msg":"","t":["none"],"re":"[a-zA-Z0-9_-]{61,61}"},{"id":"942442","pl":2,"score":5,"msg":"","t":["none"],"re":"[a-zA-Z0-9_-]{91,91}"},{"id":"942440","pl":2,"score":5,"msg":"SQL Comment Sequence Detected","t":["none","urlDecodeUni"],"re":"/\\*!?|\\*/|[';]--|--(?:[\\s\\x0b]|[^\\-]*?-)|[^&\\-]#.*?[\\s\\x0b]|;?\\x00","chain":{"op":"value_not_rx","re":"^ey[\\-0-9A-Z_a-z]+\\.ey[\\-0-9A-Z_a-z]+\\.[\\-0-9A-Z_a-z]+$"}},{"id":"942450","pl":2,"score":5,"msg":"SQL Hex Encoding Identified","t":["none","urlDecodeUni"],"re":"(?i:\\b0x[a-f\\d]{3,})"},{"id":"942510","pl":2,"score":5,"msg":"SQLi bypass attempt by ticks or backticks detected","t":["none","urlDecodeUni"],"re":"(?:`(?:(?:[\\w\\s=_\\-+{}()<@]){2,29}|(?:[A-Za-z0-9+/]{4})+(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?)`)"},{"id":"942520","pl":2,"score":5,"msg":"Detects basic SQL authentication bypass attempts 4.0/4","t":["none","urlDecodeUni"],"re":"(?i)[\"'`][\\s\\x0b]*?(?:(?:is[\\s\\x0b]+not|not[\\s\\x0b]+(?:like|glob|(?:betwee|i)n|null|regexp|match)|mod|div|sounds[\\s\\x0b]+like)\\b|[%&\\*\\+\\-/<->\\^\\|]{1,3})"},{"id":"942521","pl":2,"score":5,"msg":"Detects basic SQL authentication bypass attempts 4.1/4","t":["none","urlDecodeUni"],"re":"(?i)^(?:[^']*?(?:'[^']*?'[^']*?)*?'|[^\"]*?(?:\"[^\"]*?\"[^\"]*?)*?\"|[^`]*?(?:`[^`]*?`[^`]*?)*?`)[\\s\\x0b]*([0-9A-Z_a-z]+)\\b","chain":{"op":"group1_rx","re":"^(?:and|or)$"}},{"id":"942522","pl":2,"score":5,"msg":"Detects basic SQL authentication bypass attempts 4.1/4","t":["none","urlDecodeUni"],"re":"^.*?\\x5c['\"`](?:.*?['\"`])?\\s*(?:and|or)\\b"},{"id":"942152","pl":2,"score":5,"msg":"SQL Injection Attack: SQL function name detected","t":["none","urlDecodeUni"],"re":"(?i)\\b(?:a(?:dd(?:dat|tim)e|es_(?:de|en)crypt|s(?:cii(?:str)?|in)|tan2?)|b(?:enchmark|i(?:n_to_num|t_(?:and|count|length|x?or)))|c(?:har(?:acter)?_length|iel(?:ing)?|o(?:alesce|ercibility|llation|(?:mpres)?s|n(?:cat(?:_ws)?|nection_id|v(?:ert(?:_tz)?)?)|t)|r32|ur(?:(?:dat|tim)e|rent_(?:date|setting|time(?:stamp)?|user)))|d(?:a(?:t(?:abase(?:_to_xml)?|e(?:_(?:add|format|sub)|diff))|y(?:name|of(?:month|week|year)))|count|e(?:code|grees|s_(?:de|en)crypt)|ump)|e(?:lt|n(?:c(?:ode|rypt)|ds_?with)|x(?:p(?:ort_set)?|tract(?:value)?))|f(?:i(?:el|n)d_in_set|ound_rows|rom_(?:base64|days|unixtime))|g(?:e(?:ometrycollection|t(?:_(?:format|lock)|pgusername))|(?:r(?:eates|oup_conca)|tid_subse)t)|hex(?:toraw)?|i(?:fnull|n(?:et6?_(?:aton|ntoa)|s(?:ert|tr)|terval)|s(?:_(?:(?:free|used)_lock|ipv(?:4(?:_(?:compat|mapped))?|6)|n(?:ot(?:_null)?|ull)|superuser)|null))|json(?:_(?:a(?:gg|rray(?:_(?:elements(?:_text)?|length))?)|build_(?:array|object)|e(?:ac|xtract_pat)h(?:_text)?|object(?:_(?:agg|keys))?|populate_record(?:set)?|strip_nulls|t(?:o_record(?:set)?|ypeof))|b(?:_(?:array(?:_(?:elements(?:_text)?|length))?|build_(?:array|object)|object(?:_(?:agg|keys))?|e(?:ac|xtract_pat)h(?:_text)?|insert|p(?:ath_(?:(?:exists|match)(?:_tz)?|query(?:_(?:(?:array|first)(?:_tz)?|tz))?)|opulate_record(?:set)?|retty)|s(?:et(?:_lax)?|trip_nulls)|t(?:o_record(?:set)?|ypeof)))?|path)?|l(?:ast_(?:day|inser_id)|case|e(?:as|f)t|i(?:kel(?:ihood|y)|nestring)|o(?:_(?:from_bytea|put)|ad_file|ca(?:ltimestamp|te)|g(?:10|2)|wer)|pad|trim)|m(?:a(?:ke(?:_set|date)|ster_pos_wait)|d5|i(?:crosecon)?d|onthname|ulti(?:linestring|po(?:int|lygon)))|n(?:ame_const|ot_in|ullif)|o(?:ct(?:et_length)?|(?:ld_passwo)?rd)|p(?:eriod_(?:add|diff)|g_(?:client_encoding|(?:databas|read_fil)e|l(?:argeobject|s_dir)|sleep|user)|o(?:(?:lyg|siti)on|w)|rocedure_analyse)|qu(?:arter|ery_to_xml|ote)|r(?:a(?:dians|nd|wtohex)|elease_lock|ow_(?:count|to_json)|pad|trim)|s(?:chema|e(?:c_to_time|ssion_user)|ha[12]?|in|oundex|pace|q(?:lite_(?:compileoption_(?:get|used)|source_id)|rt)|t(?:arts_?with|d(?:dev_(?:po|sam)p)?|r(?:_to_date|cmp))|ub(?:(?:dat|tim)e|str(?:ing(?:_index)?)?)|ys(?:date|tem_user))|t(?:ime(?:_(?:format|to_sec)|diff|stamp(?:add|diff)?)|o(?:_(?:base64|jsonb?)|n?char|(?:day|second)s)|r(?:im|uncate))|u(?:case|n(?:compress(?:ed_length)?|hex|i(?:str|x_timestamp)|likely)|(?:pdatexm|se_json_nul)l|tc_(?:date|time(?:stamp)?)|uid(?:_short)?)|var(?:_(?:po|sam)p|iance)|we(?:ek(?:day|ofyear)|ight_string)|xmltype|yearweek)[^0-9A-Z_a-z]*\\("},{"id":"942321","pl":2,"score":5,"msg":"Detects MySQL and PostgreSQL stored procedure/function injections","t":["none","urlDecodeUni"],"re":"(?i)create[\\s\\x0b]+(?:function|procedure)[\\s\\x0b]*?[0-9A-Z_a-z]+[\\s\\x0b]*?\\([\\s\\x0b]*?\\)[\\s\\x0b]*?-|d(?:eclare[^0-9A-Z_a-z]+[#@][\\s\\x0b]*?[0-9A-Z_a-z]+|iv[\\s\\x0b]*?\\([\\+\\-]*[\\s\\x0b\\.0-9]+,[\\+\\-]*[\\s\\x0b\\.0-9]+\\))|exec[\\s\\x0b]*?\\([\\s\\x0b]*?@|(?:lo_(?:impor|ge)t|procedure[\\s\\x0b]+analyse)[\\s\\x0b]*?\\(|;[\\s\\x0b]*?(?:declare|open)[\\s\\x0b]+[\\-0-9A-Z_a-z]+|::(?:b(?:igint|ool)|double[\\s\\x0b]+precision|int(?:eger)?|numeric|oid|real|(?:tex|smallin)t)"},{"id":"942251","pl":3,"score":5,"msg":"Detects HAVING injections","t":["none","urlDecodeUni"],"re":"(?i)\\W+\\d*?\\s*?\\bhaving\\b\\s*?[^\\s\\-]"},{"id":"942490","pl":3,"score":5,"msg":"Detects classic SQL injection probings 3/3","t":["none","urlDecodeUni"],"re":"[\"'`][\\s\\d]*?[^\\w\\s]\\W*?\\d\\W*?.*?[\"'`\\d]"},{"id":"942420","pl":3,"score":3,"msg":"Restricted SQL Character Anomaly Detection (cookies): # of special characters exceeded (8)","t":["none","urlDecodeUni"],"re":"((?:[~!@#\\$%\\^&\\*\\(\\)\\-\\+=\\{\\}\\[\\]\\|:;\"'\u00b4\u2019\u2018`<>][^~!@#\\$%\\^&\\*\\(\\)\\-\\+=\\{\\}\\[\\]\\|:;\"'\u00b4\u2019\u2018`<>]*?){8})"},{"id":"942431","pl":3,"score":3,"msg":"Restricted SQL Character Anomaly Detection (args): # of special characters exceeded (6)","t":["none","urlDecodeUni"],"re":"((?:[~!@#\\$%\\^&\\*\\(\\)\\-\\+=\\{\\}\\[\\]\\|:;\"'\u00b4\u2019\u2018`<>][^~!@#\\$%\\^&\\*\\(\\)\\-\\+=\\{\\}\\[\\]\\|:;\"'\u00b4\u2019\u2018`<>]*?){6})"},{"id":"942460","pl":3,"score":3,"msg":"Meta-Character Anomaly Detection Alert - Repetitive Non-Word Characters","t":["none"],"re":"\\W{4}"},{"id":"942511","pl":3,"score":5,"msg":"SQLi bypass attempt by ticks detected","t":["none","urlDecodeUni"],"re":"(?:'(?:(?:[\\w\\s=_\\-+{}()<@]){2,29}|(?:[A-Za-z0-9+/]{4})+(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?)')"},{"id":"942530","pl":3,"score":5,"msg":"SQLi query termination detected","t":["none","urlDecodeUni"],"re":"';"},{"id":"942421","pl":4,"score":3,"msg":"Restricted SQL Character Anomaly Detection (cookies): # of special characters exceeded (3)","t":["none","urlDecodeUni"],"re":"((?:[~!@#\\$%\\^&\\*\\(\\)\\-\\+=\\{\\}\\[\\]\\|:;\"'\u00b4\u2019\u2018`<>][^~!@#\\$%\\^&\\*\\(\\)\\-\\+=\\{\\}\\[\\]\\|:;\"'\u00b4\u2019\u2018`<>]*?){3})"},{"id":"942432","pl":4,"score":3,"msg":"Restricted SQL Character Anomaly Detection (args): # of special characters exceeded (2)","t":["none","urlDecodeUni"],"re":"((?:[~!@#\\$%\\^&\\*\\(\\)\\-\\+=\\{\\}\\[\\]\\|:;\"'\u00b4\u2019\u2018`<>][^~!@#\\$%\\^&\\*\\(\\)\\-\\+=\\{\\}\\[\\]\\|:;\"'\u00b4\u2019\u2018`<>]*?){2})"}]}]=]

local rules_cache = {}

local function prepare(obj, label)
    if type(obj) ~= "table" or type(obj.rules) ~= "table" or #obj.rules == 0 then
        return nil, "rule set from " .. label .. " is empty or malformed"
    end
    for _, r in ipairs(obj.rules) do
        r.tkey = concat(r.t or {}, ",")
    end
    core.log.warn("sqli-body-guard: loaded ", #obj.rules, " rules from ", label)
    return obj.rules
end

local function load_rules(path)
    local key = path or "<embedded>"
    local cached = rules_cache[key]
    if cached then return cached end

    local data, label
    if path and path ~= "" then
        local f, err = io.open(path, "r")
        if not f then return nil, "cannot open " .. path .. ": " .. tostring(err) end
        data = f:read("*a")
        f:close()
        label = path
    elseif EMBEDDED_JSON then
        data, label = EMBEDDED_JSON, "embedded rule set"
    else
        return nil, "no rules: embed them (build_embedded.py) or set rules_file"
    end

    local rules, perr = prepare(core.json.decode(data), label)
    if not rules then return nil, perr end
    rules_cache[key] = rules
    return rules
end

---------------------------------------------------------------------------
-- ModSecurity transformations used by the 942 rules
---------------------------------------------------------------------------
local function utf8_char(cp)
    if cp < 0x80 then return string.char(cp) end
    if cp < 0x800 then
        return string.char(0xC0 + math.floor(cp / 64), 0x80 + cp % 64)
    end
    return string.char(0xE0 + math.floor(cp / 4096),
                       0x80 + math.floor(cp / 64) % 64, 0x80 + cp % 64)
end

local TRANSFORM = {
    none = function(s) return s end,
    urlDecodeUni = function(s)
        if s:find("%u", 1, true) then
            s = (s:gsub("%%u(%x%x%x%x)", function(h) return utf8_char(tonumber(h, 16)) end))
        end
        return ngx.unescape_uri(s)
    end,
    replaceComments    = function(s) return (re_gsub(s, [[/\*.*?(?:\*/|$)]], " ", "jos")) end,
    removeNulls        = function(s) return (re_gsub(s, [[\x00]], "", "jo")) end,
    removeCommentsChar = function(s) return (re_gsub(s, [[/\*|\*/|--|#]], "", "jo")) end,
    lowercase          = string.lower,
    removeWhitespace   = function(s) return (re_gsub(s, [[\s]], "", "jo")) end,
    utf8toUnicode      = function(s) return s end,   -- approximation: left as-is
}

local function transformed(value, rule, cache)
    local key = rule.tkey
    local v = cache[key]
    if v then return v end
    v = value
    for _, t in ipairs(rule.t) do
        local fn = TRANSFORM[t]
        if fn then v = fn(v) end
    end
    cache[key] = v
    return v
end

---------------------------------------------------------------------------
-- rule matching
---------------------------------------------------------------------------
local function chain_ok(chain, m, v)
    if not chain then return true end
    local op = chain.op
    if op == "groups_equal" then
        return m[1] ~= nil and m[1] ~= false and m[1] == m[2]
    elseif op == "groups_differ" then
        return m[1] ~= m[2]
    elseif op == "group1_rx" then
        return (re_find(m[1] or "", chain.re, "jo")) ~= nil
    elseif op == "value_not_rx" then
        return re_find(v, chain.re, "jo") == nil
    end
    return false
end

-- true = matched; errors count as a match (fail closed: a regex that blew a
-- PCRE limit must not become a way to evade the check)
local function rule_matches(rule, v)
    if not rule.chain and not rule.multi then
        local from, _, err = re_find(v, rule.re, "jo")
        if err then
            core.log.error("sqli-body-guard: regex error in rule ", rule.id, ": ", err)
            return true
        end
        return from ~= nil
    end

    if rule.multi then
        local it, err = re_gmatch(v, rule.re, "jo")
        if not it then
            core.log.error("sqli-body-guard: regex error in rule ", rule.id, ": ", err)
            return true
        end
        while true do
            local m, merr = it()
            if merr then
                core.log.error("sqli-body-guard: regex error in rule ", rule.id, ": ", merr)
                return true
            end
            if not m then return false end
            if chain_ok(rule.chain, m, v) then return true end
        end
    end

    local m, err = re_match(v, rule.re, "jo")
    if err then
        core.log.error("sqli-body-guard: regex error in rule ", rule.id, ": ", err)
        return true
    end
    return m ~= nil and chain_ok(rule.chain, m, v)
end

local function inspect_value(conf, rules, value, st)
    local cache = {}
    for _, r in ipairs(rules) do
        if r.pl <= conf.paranoia_level then
            local v = transformed(value, r, cache)
            if rule_matches(r, v) then
                st.score = st.score + r.score
                st.ids[#st.ids + 1] = r.id
            end
        end
    end
end

---------------------------------------------------------------------------
-- body -> list of {name, value}
---------------------------------------------------------------------------
local function add(out, conf, name, value)
    if #out >= conf.max_values then return false, "too many fields" end
    if #value > conf.max_value_length then return false, "field too long", 413 end
    out[#out + 1] = { name = name, value = value }
    return true
end

local function collect_form(body, conf, out)
    local args, err = ngx.decode_args(body, 0)         -- 0 = no truncation (extra args would be a bypass)
    if not args then return false, "invalid form body: " .. tostring(err) end
    for k, v in pairs(args) do
        if conf.inspect_names then
            local ok, e, code = add(out, conf, "name:" .. k, k)
            if not ok then return false, e, code end
        end
        local vals = (type(v) == "table") and v or { v }
        for _, x in ipairs(vals) do
            if type(x) == "string" then
                local ok, e, code = add(out, conf, k, x)
                if not ok then return false, e, code end
            end
        end
    end
    return true
end

local function walk_json(node, path, conf, out, depth)
    if depth > conf.max_depth then return false, "json nested too deeply" end
    local t = type(node)
    if t == "string" then
        return add(out, conf, path, node)
    elseif t == "number" then
        return add(out, conf, path, tostring(node))
    elseif t == "table" then
        for k, v in pairs(node) do
            local child = path
            if type(k) == "string" then
                if conf.inspect_names then
                    local ok, e, code = add(out, conf, "name:" .. k, k)
                    if not ok then return false, e, code end
                end
                child = (path == "") and k or (path .. "." .. k)
            else
                child = path .. "[" .. tostring(k) .. "]"
            end
            local ok, e, code = walk_json(v, child, conf, out, depth + 1)
            if not ok then return false, e, code end
        end
    end
    return true      -- booleans / null: nothing to inspect
end

---------------------------------------------------------------------------
-- access phase
---------------------------------------------------------------------------
function _M.access(conf, ctx)
    local method = ngx.req.get_method()
    local wanted = false
    for _, m in ipairs(conf.methods or { "POST", "PUT", "PATCH", "DELETE" }) do
        if m == method then wanted = true; break end
    end
    if not wanted then return end

    local body, berr = core.request.get_body(conf.max_body_size, ctx)
    if not body then
        if berr then
            return 413, { message = "sqli-body-guard: request body too large" }
        end
        return                                           -- no body
    end
    if body == "" then return end

    local rules, rerr = load_rules(conf.rules_file)
    if not rules then
        core.log.error("sqli-body-guard: ", rerr)
        return 503, { message = "sqli-body-guard: rule set unavailable" }
    end

    local ct = (core.request.header(ctx, "Content-Type") or ""):lower()
    local main = ct:match("^%s*([^;%s]+)") or ""

    local out, ok, err, code = {}, true, nil, nil
    if main == "application/x-www-form-urlencoded" then
        ok, err, code = collect_form(body, conf, out)
    elseif main == "application/json" or main:find("^application/[%w.%-]+%+json$") then
        local data, derr = core.json.decode(body)
        if data == nil then
            return 400, { message = "sqli-body-guard: invalid JSON body" }
        end
        ok, err, code = walk_json(data, "", conf, out, 1)
    else
        if conf.unsupported_body == "allow" then
            core.log.warn("sqli-body-guard: body NOT inspected, content-type=", main)
            return
        end
        return 415, { message = "sqli-body-guard: unsupported content type" }
    end

    if not ok then
        return code or 400, { message = "sqli-body-guard: " .. tostring(err) }
    end

    local st = { score = 0, ids = {} }
    local culprit
    for _, e in ipairs(out) do
        inspect_value(conf, rules, e.value, st)
        if st.score >= conf.threshold then culprit = e; break end
    end

    if not culprit then return end

    local sample = re_gsub(culprit.value:sub(1, 120), [=[[^\x20-\x7e]]=], "?", "jo")
    core.log.warn("sqli-body-guard: ", conf.mode == "block" and "BLOCK" or "DETECT",
                  " score=", st.score, " method=", method, " uri=", ctx.var.uri,
                  " field=", culprit.name, " rules=", concat(st.ids, ","),
                  " data=", sample)

    if conf.mode == "block" then
        return 403, { message = "Forbidden" }
    end
end

return _M
