#include <assert.h>
#include "../coordinator.h"
#include "coordinator_fixture.h"
#include "history_v2_schema.h"

static sqlite3_int64
value(const char *sql)
{
	sqlite3_stmt *st=NULL; assert(sqlite3_prepare_v2(history_session.database_state.handle,sql,-1,&st,NULL)==SQLITE_OK);
	assert(sqlite3_step(st)==SQLITE_ROW); sqlite3_int64 result=sqlite3_column_int64(st,0); sqlite3_finalize(st); return result;
}

/* Assertions run against the production history module, never coordinator copies. */
static int
population(uint64_t start, uint64_t end, const char *country, int asn, int family,
    const char *session, struct source_history_result *result)
{
	struct history_query query;
	history_query_attach(&query, history_session.database_state.handle);
	int rc = history_query_source_population(&query, start, end, country, asn, family, session, result);
	history_query_close(&query);
	return rc;
}

static int
covered(uint64_t start, uint64_t end, const char *session)
{
	struct history_query query;
	history_query_attach(&query, history_session.database_state.handle);
	int rc = history_query_source_coverage(&query, start, end, session);
	history_query_close(&query);
	return rc;
}

static void
fresh(void)
{
	assert(db_writer_stop_and_reset(&history_session.db_writer_context.queue, 1000) == 0);
	db_writer_context_destroy(&history_session.db_writer_context);
	db_writer_context_init(&history_session.db_writer_context);
	db_close(); strlcpy(options.db_path,":memory:",sizeof(options.db_path)); assert(db_open()==0);
	history_session.db_history_tainted=history_session.db_writer_context.queue.cancel_requested=history_session.db_writer_context.queue.stop_requested=workers_stop=0;
	history_session.db_writer_context.queue.worker_exited=history_session.db_writer_context.queue.worker_busy=history_session.db_writer_context.queue.worker_started=0;
	history_session.db_writer_context.queue.worker_started = 0;
	history_session.db_writer_context.queue.worker_exited = 0;
	atomic_store(&history_session.db_writer_context.queue.stop_requested, 0);
	atomic_store(&history_session.db_writer_context.queue.cancel_requested, 0);
	history_session.db_writer_context.queue.head=history_session.db_writer_context.queue.tail=history_session.db_writer_context.queue.count=0;
	history_session.db_jobs_dropped=history_session.db_packets_lost=history_session.db_write_failures=history_session.flush_successes=0;
}

static struct live_source
row(uint64_t minute, uint32_t id, uint64_t requests, double first, double last, unsigned int period)
{
	struct live_source source={0}; source.used=1; source.family=AF_INET; source.addr4.s_addr=htonl(0xc0000000U+id);
	source.minute=minute; source.minute_packets=source.minute_client_requests=requests;
	strlcpy(source.country,id%2?"US":"GB",CODELEN); source.asn=id%2?100:200;
	source.minute_first_seen=source.minute_client_first=first; source.minute_last_seen=source.minute_client_last=last;
	source.minute_version_mask=8; source.version_mask=15;
	if(requests>1) {
		source.interval_count=requests-1; source.interval_sum=(double)(requests-1)*period;
		source.interval_hist[poll_bin(period)]=requests-1;
		source.minute_first_interval_prev=first; source.minute_first_interval=period;
	}
	return source;
}

static void
period_row(const char *session,uint64_t minute,int complete,int source_coverage)
{
	char sql[2048];
	snprintf(sql,sizeof(sql),"INSERT OR IGNORE INTO capture_session VALUES('%s',1,1,1,%llu,%llu,1,0,0,0)",session,
	    (unsigned long long)(minute*60000000ULL),(unsigned long long)((minute+1)*60000000ULL)); assert(db_exec(sql)==0);
	snprintf(sql,sizeof(sql),"INSERT INTO capture_minute(session_id,minute,start_us,end_us,duration_us,closed,complete,metric_format,interval_format,errors,seen,rejected,ignored,pre_truncated,accounted,requests,data,control,private,invalid,truncated,interval_count,interval_sum,interval_hist,source_format,source_coverage) "
	    "VALUES('%s',%llu,%llu,%llu,60000000,1,%d,1,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,'',1,%d)",session,
	    (unsigned long long)minute,(unsigned long long)(minute*60000000ULL),(unsigned long long)((minute+1)*60000000ULL),complete,source_coverage);
	assert(db_exec(sql)==0);
}

static void
test_migration_and_snapshot(void)
{
	char path[]="/tmp/ntpgeo-source-v1.XXXXXX"; int fd=mkstemp(path); assert(fd>=0); close(fd);
	strlcpy(options.db_path,path,sizeof(options.db_path)); assert(sqlite3_open(path,&history_session.database_state.handle)==SQLITE_OK);
	assert(db_exec(history_schema_sql)==0); assert(db_exec("INSERT INTO schema_version VALUES(1,1);INSERT INTO capture_session VALUES('old',1,1,1,0,0,1,0,0,0)")==0);
	db_close(); assert(db_open()==0 && value("SELECT version FROM schema_version")==3);
	assert(value("SELECT instr(sql,'WITHOUT ROWID') FROM sqlite_master WHERE name='source_history'")>0);
	assert(value("SELECT COUNT(*) FROM sqlite_master WHERE name='capture_source'")==0);
	assert(value("SELECT COUNT(*) FROM pragma_table_info('capture_minute') WHERE name='source_format'")==1);
	db_close(); assert(db_open()==0 && value("SELECT COUNT(*) FROM capture_session")==1);
	struct live_source a=row(100,1,5,6000,6256,64);
	assert(db_source_history("a",&a)==0 && db_source_history("a",&a)==0);
	assert(value("SELECT SUM(client_requests) FROM source_rows")==5 && value("SELECT version_mask FROM source_rows")==8);
	/* Equal values are stored as NULL and read back through the view. */
	assert(value("SELECT (last_seen IS NULL)+(client_first IS NULL)+(client_last IS NULL) FROM source_history")==2);
	assert(value("SELECT client_first=first_seen AND client_last=6256 AND first_interval=64 FROM source_rows")==1);
	a.minute_client_requests=6; a.minute_packets=6; a.interval_count=5; a.interval_hist[4]=5; a.interval_sum=320;
	assert(db_source_history("a",&a)==0 && value("SELECT SUM(client_requests) FROM source_rows")==6);
	assert(db_source_history("b",&a)==0 && value("SELECT COUNT(*) FROM source_rows")==2);
	assert(value("SELECT COUNT(DISTINCT run) FROM source_rows")==2 && value("SELECT COUNT(*) FROM capture_run")==2);
	assert(db_exec("UPDATE schema_version SET version=4")==0); db_close(); assert(db_open()==-1 && db_open_readonly()==-1);
	unlink(path);
}

static void
drop_temp(void)
{
	assert(db_exec("DROP TABLE IF EXISTS temp.source_population;DROP TABLE IF EXISTS temp.source_window")==0);
}

static void
population_text(int hours, int reopen, char *text, size_t size)
{
	const struct report_context reports = report_context_from_options();
	FILE *output=tmpfile(); assert(output!=NULL); fflush(stdout);
	int saved=dup(STDOUT_FILENO); assert(saved>=0 && dup2(fileno(output),STDOUT_FILENO)>=0);
	assert((reopen?sandboxed_population(hours):report_source_population(&reports, history_session.database_state.handle, hours))==0);
	fflush(stdout); assert(dup2(saved,STDOUT_FILENO)>=0); close(saved);
	rewind(output); size_t length=fread(text,1,size-1,output); text[length]='\0'; fclose(output);
}

static void
test_migrated_legacy_fallback(void)
{
	db_close(); char path[]="/tmp/ntpgeo-source-legacy.XXXXXX";
	int fd=mkstemp(path); assert(fd>=0); close(fd); strlcpy(options.db_path,path,sizeof(options.db_path));
	assert(sqlite3_open(path,&history_session.database_state.handle)==SQLITE_OK && db_exec(history_schema_sql)==0);
	assert(db_exec("INSERT INTO schema_version VALUES(1,1)")==0);
	db_close(); assert(db_open()==0 && value("SELECT version FROM schema_version")==3);
	/* Nothing writes legacy rows any more; insert what an old version wrote. */
	assert(db_exec("WITH RECURSIVE n(m) AS(VALUES(30000) UNION ALL SELECT m+1 FROM n WHERE m<30001) "
	    "INSERT INTO source_minute SELECT m,2,X'C0000001','US',100,2,m*60,m*60+8,1,8,8,8,'0,0,0,0,0,0,0,0,0,0,0',1 FROM n "
	    "UNION ALL SELECT m,2,X'C0000002','GB',200,9,m*60,m*60+32,8,32,4,4,'0,0,0,0,0,0,0,0,0,0,0',1 FROM n")==0);
	assert(value("SELECT COUNT(*) FROM source_rows")==0); db_close();
	strlcpy(options.population_country,"US",CODELEN); options.population_asn=100; options.population_family=AF_INET;
	char text[8192]; population_text(1,1,text,sizeof(text));
	assert(strstr(text,"Legacy fallback") && strstr(text,"packets 4, sources 1"));
	assert(strstr(text,"top10=4 (100.00%)") && strstr(text,"Historical polling: N/A"));
	assert(!strstr(text,"EXPERIMENTAL same-window qualified QPS="));
	options.population_country[0]='\0'; options.population_asn=-1; options.population_family=0;
	assert(db_open_readonly()==0 && value("SELECT COUNT(*) FROM source_rows")==0);
	assert(value("SELECT SUM(packets) FROM source_minute")==22); db_close(); unlink(path);
}

static void
test_window_weights_filters(void)
{
	fresh(); uint64_t start=30000,end=start+360; double begin=(double)(start*60);
	const char *session="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
	for(uint64_t m=start;m<end;m++) period_row(session,m,1,1);
	for(uint32_t id=1;id<=101;id++) {
		unsigned int period=id==1?16:1024; uint64_t requests=id==1?601:5;
		struct live_source source=row(start+2,id,requests,begin+100,begin+100+(double)(requests-1)*period,period);
		assert(db_source_history(session,&source)==0);
	}
	struct source_history_result result;
	assert(population(start,end,"",-1,0,session,&result)==0);
	assert(result.sources==101 && result.associations==101 && result.packets==1101 && result.requests==1101);
	assert(result.intervals==1000 && poll_quantile(result.hist,result.intervals,50)==2);
	uint64_t sources=0; for(int i=0;i<HIST_BINS;i++) sources+=result.cohorts.votes[0][i];
	assert(sources==101 && poll_quantile(result.cohorts.votes[0],sources,50)==8);
	assert(covered(start,end,session)==1);
	drop_temp(); strlcpy(options.population_session,session,sizeof(options.population_session));
	char text[8192]; population_text(6,0,text,sizeof(text));
	assert(strstr(text,"EXPERIMENTAL same-window qualified QPS=") && !strstr(text,"Historical model: N/A"));
	assert(strstr(text,"sources=100 (99.01%) data packets=500 (45.41%)"));
	assert(strstr(text,">24h=N/A (incomplete or short observation)"));
	drop_temp(); assert(db_exec("UPDATE source_history SET poll_flags=1")==0);
	population_text(6,0,text,sizeof(text)); assert(strstr(text,"low-confidence interval evidence"));
	assert(db_exec("UPDATE source_history SET poll_flags=0")==0);
	options.population_session[0]='\0';
	drop_temp(); assert(population(start,end,"GB",200,AF_INET,session,&result)==0);
	assert(result.sources==50 && result.packets==250 && result.requests==250 && result.intervals==200);
	assert(poll_quantile(result.hist,result.intervals,50)==8);
	drop_temp(); assert(population(start,end,"US",200,AF_INET,session,&result)==0 && result.sources==0);
	drop_temp();
	struct live_source previous=row(start-1,2,2,begin-100,begin-36,64); assert(db_source_history(session,&previous)==0);
	assert(population(start,end,"GB",200,AF_INET,session,&result)==0 && result.preexisting==1 && result.new_sources==49);
	drop_temp(); assert(db_exec("UPDATE capture_minute SET source_coverage=0 WHERE minute=30001")==0);
	assert(covered(start,end,session)==0);
	assert(db_exec("UPDATE capture_minute SET source_coverage=1")==0);
	assert(db_exec("UPDATE capture_session SET interval_format=99")==0);
	assert(covered(start,end,session)==0 && covered(start,end,"")==0);
	assert(db_exec("UPDATE capture_session SET interval_format=1")==0);
	const char *other="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
	period_row(other,start,0,1); struct live_source repeat=row(start,2,5,begin+1,begin+257,64);
	assert(db_source_history(other,&repeat)==0);
	assert(population(start,end,"GB",200,AF_INET,"",&result)==0 && result.sources==50 && result.associations==51 && result.runs==2);
	assert(covered(start,end,"")==0); drop_temp();
	population_text(6,0,text,sizeof(text));
	assert(strstr(text,"Historical model: N/A") && !strstr(text,"EXPERIMENTAL same-window qualified QPS=")); drop_temp();
	assert(strstr(text,"30-60m=N/A (incomplete or short observation)"));
}

static void
test_boundaries_formats(void)
{
	fresh(); uint64_t start=1000,end=1060; double begin=(double)(start*60);
	struct live_source source=row(start,1,5,begin+32,begin+224,64);
	source.interval_count=4; source.interval_hist[4]=4; source.interval_sum=256;
	source.minute_first_interval_prev=begin-32; source.minute_first_interval=64;
	assert(db_source_history("a",&source)==0);
	struct source_history_result result;
	assert(population(start,end,"",-1,0,"",&result)==0 && result.boundary_excluded==1 && result.intervals==3);
	assert(result.cohorts.votes[0][4]==0); drop_temp();
	assert(db_exec("UPDATE source_history SET interval_format=0,interval_hist='1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16'")==0);
	assert(population(start,end,"",-1,0,"",&result)==0 && result.incompatible_rows==1 && result.intervals==0); drop_temp();
	assert(db_exec("UPDATE source_history SET interval_format=1,interval_hist='0,0,0,0,4,0,0,0,0,0,0',client_first=59999")==0);
	assert(population(start,end,"",-1,0,"",&result)==0 && result.ambiguous_rows==1 && result.intervals==0); drop_temp();
	assert(db_exec("UPDATE source_history SET client_first=60032,first_interval=-1")==0);
	assert(population(start,end,"",-1,0,"",&result)==0 && result.ambiguous_rows==1 && result.intervals==0); drop_temp();
	assert(db_exec("UPDATE source_history SET client_first=59999,interval_count=0,interval_sum=0,interval_hist='0,0,0,0,0,0,0,0,0,0,0'")==0);
	assert(population(start,end,"",-1,0,"",&result)==0 && result.ambiguous_rows==1 && result.intervals==0); drop_temp();
	/* Stored counts are SQLite integers; a bin above INT64_MAX is corrupt, not data. */
	assert(db_exec("UPDATE source_history SET interval_hist='18446744073709551615,0,0,0,0,0,0,0,0,0,0',client_first=60032,first_interval=0,interval_count=4,interval_sum=256")==0);
	assert(population(start,end,"",-1,0,"",&result)==0 && result.incompatible_rows==1 && result.intervals==0); drop_temp();
	/* Packed histograms: a zero count, a bin past the end and a cut-off count are corrupt. */
	static const char *const corrupt[] = {"X'0400'", "X'0B04'", "X'0480'", "X'04'"};
	for (size_t i = 0; i < sizeof(corrupt) / sizeof(corrupt[0]); i++) {
		char sql[256];
		snprintf(sql, sizeof(sql), "UPDATE source_history SET interval_hist=%s,interval_count=4", corrupt[i]);
		assert(db_exec(sql)==0);
		assert(population(start,end,"",-1,0,"",&result)==0 && result.incompatible_rows==1 && result.intervals==0); drop_temp();
	}
	assert(db_exec("UPDATE source_history SET interval_hist=X'0404',interval_count=4,interval_sum=256,first_interval=64")==0);
	assert(population(start,end,"",-1,0,"",&result)==0 && result.incompatible_rows==0 && result.intervals==3); drop_temp();
}

#define V2_A "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
#define V2_B "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

/* A schema-2 file as 3.7.0 left it: both address copies, text histograms,
 * 75 minutes of run A (three chunks) and 11 of run B. */
static void
schema2_file(const char *path)
{
	strlcpy(options.db_path,path,sizeof(options.db_path));
	assert(sqlite3_open(path,&history_session.database_state.handle)==SQLITE_OK);
	assert(db_exec(history_schema_sql)==0 && db_exec(history_v2_source_schema_sql)==0);
	assert(db_exec("CREATE TABLE traffic(minute INTEGER NOT NULL,country TEXT NOT NULL,family INTEGER NOT NULL,"
	    "packets INTEGER NOT NULL,PRIMARY KEY(minute,country,family));"
	    "CREATE TABLE minute_stats(minute INTEGER PRIMARY KEY,packets INTEGER NOT NULL);")==0);
	assert(db_exec("ALTER TABLE capture_minute ADD COLUMN source_format INTEGER NOT NULL DEFAULT 0;"
	    "ALTER TABLE capture_minute ADD COLUMN source_coverage INTEGER NOT NULL DEFAULT 0;"
	    "INSERT INTO schema_version VALUES(1,2);"
	    "CREATE TABLE source_minute(minute INTEGER NOT NULL,family INTEGER NOT NULL,source BLOB NOT NULL,"
	    "country TEXT NOT NULL,asn INTEGER NOT NULL,packets INTEGER NOT NULL,first_seen REAL NOT NULL,last_seen REAL NOT NULL,"
	    "interval_count INTEGER NOT NULL,interval_sum REAL NOT NULL,interval_min REAL NOT NULL,interval_max REAL NOT NULL,"
	    "interval_hist TEXT NOT NULL,PRIMARY KEY(minute,family,source));")==0);
	for(uint64_t m=30000;m<30075;m++) period_row(V2_A,m,1,1);
	for(uint64_t m=30020;m<30031;m++) period_row(V2_B,m,1,1);
	assert(db_exec("WITH RECURSIVE n(m) AS(VALUES(30000) UNION ALL SELECT m+1 FROM n WHERE m<30074) "
	    "INSERT INTO capture_source SELECT '" V2_A "',m,2,X'C0000001','US',100,5,5,m*60+1,m*60+33,m*60+1,m*60+33,1,4,32,'0,0,0,4,0,0,0,0,0,0,0',8,0,m*60-7,8 FROM n "
	    "UNION ALL SELECT '" V2_A "',m,2,X'C0000002','GB',200,1,1,m*60+10,m*60+10,m*60+10,m*60+10,1,0,0,'0,0,0,0,0,0,0,0,0,0,0',4,0,0,0 FROM n "
	    "UNION ALL SELECT '" V2_A "',m,10,X'20010DB8000000000000000000000001','US',100,3,2,m*60+5,m*60+50,m*60+6,m*60+40,1,1,30,'0,0,0,0,1,0,0,0,0,0,0',8,1,m*60-30,30 FROM n;"
	    "INSERT INTO capture_source VALUES('" V2_A "',30010,2,X'C0000003','US',100,2,2,600601,600602,600601,600602,0,1,1,'1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16',8,0,0,1);"
	    "WITH RECURSIVE n(m) AS(VALUES(30020) UNION ALL SELECT m+1 FROM n WHERE m<30030) "
	    "INSERT INTO capture_source SELECT '" V2_B "',m,2,X'C0000002','GB',200,2,2,m*60+3,m*60+19,m*60+3,m*60+19,1,1,16,'0,0,1,0,0,0,0,0,0,0,0',8,0,m*60-13,16 FROM n;"
	    "INSERT INTO source_minute SELECT minute,family,source,country,asn,packets,first_seen,last_seen,interval_count,interval_sum,0,0,interval_hist "
	    "FROM capture_source WHERE session_id='" V2_A "';")==0);
	db_close();
}

static void
population_all(struct source_history_result results[3])
{
	assert(population(30000,30075,"",-1,0,"",&results[0])==0); drop_temp();
	assert(population(30000,30075,"US",100,AF_INET,"",&results[1])==0); drop_temp();
	assert(population(30000,30075,"",-1,0,V2_B,&results[2])==0); drop_temp();
}

static void
test_schema2_upgrade(void)
{
	struct source_history_result before[3], during[3], after[3];
	struct history_status_result status;
	struct history_query query;
	char path[]="/tmp/ntpgeo-source-v2.XXXXXX"; int fd=mkstemp(path); assert(fd>=0); close(fd);
	fresh(); db_close(); schema2_file(path);
	/* Reports read a schema-2 file without changing it. */
	assert(db_open_readonly()==0); population_all(before);
	assert(before[0].associations==5 && before[0].runs==2 && before[0].incompatible_rows==1);
	assert(before[2].associations==1 && before[2].packets==22);
	history_query_attach(&query,history_session.database_state.handle);
	assert(history_query_status(&query,&status)==0 && status.source_count==237 && status.schema_version==2);
	history_query_close(&query); db_close();
	/* Stop the upgrade in run A's second chunk; reports see old and moved rows. */
	assert(sqlite3_open(path,&history_session.database_state.handle)==SQLITE_OK);
	assert(db_exec(history_source_schema_sql)==0);
	assert(db_exec("CREATE TRIGGER stop_upgrade BEFORE INSERT ON source_history WHEN NEW.minute=30040 "
	    "BEGIN SELECT RAISE(ABORT,'upgrade stopped by test'); END;")==0);
	db_close();
	assert(db_open()==0 && value("SELECT version FROM schema_version")==2);
	assert(value("SELECT COUNT(*) FROM source_minute")==0);
	assert(value("SELECT COUNT(*) FROM source_history")==91 && value("SELECT COUNT(*) FROM capture_source")==146);
	db_close(); assert(db_open_readonly()==0); population_all(during);
	assert(memcmp(before,during,sizeof(before))==0); db_close();
	/* The next start finishes the move. */
	assert(sqlite3_open(path,&history_session.database_state.handle)==SQLITE_OK && db_exec("DROP TRIGGER stop_upgrade")==0);
	db_close(); assert(db_open()==0 && value("SELECT version FROM schema_version")==3);
	assert(value("SELECT COUNT(*) FROM sqlite_master WHERE name LIKE 'capture_source%'")==0);
	assert(value("SELECT COUNT(*) FROM source_history")==237 && value("SELECT COUNT(*) FROM capture_run")==2);
	/* Packed histograms; old text that does not parse is kept as text. */
	assert(value("SELECT COUNT(*) FROM source_history WHERE typeof(interval_hist)='text'")==1);
	assert(value("SELECT COUNT(*) FROM source_history WHERE interval_hist=X'0304'")==75);
	assert(value("SELECT COUNT(*) FROM source_history WHERE client_first IS NULL AND client_last IS NULL")==162);
	db_close(); assert(db_open_readonly()==0); population_all(after);
	assert(memcmp(before,after,sizeof(before))==0);
	history_query_attach(&query,history_session.database_state.handle);
	assert(history_query_status(&query,&status)==0 && status.source_count==237 && status.schema_version==3);
	history_query_close(&query); db_close(); unlink(path);
}

static struct flush_job
source_job(const char *session, uint64_t minute)
{
	struct flush_job job={0}; job.minute=minute; job.packets=5; job.persist_sources=1;
	strlcpy(job.countries[0].code,"US",CODELEN); job.countries[0].total=job.countries[0].v4=5;
	job.sources=calloc(1,sizeof(*job.sources)); assert(job.sources); job.source_count=1;
	job.sources[0]=row(minute,1,5,(double)(minute*60),(double)(minute*60+32),8);
	strlcpy(job.history.session,session,sizeof(job.history.session)); job.history.minute=minute;
	job.history.start_us=job.history.session_start_us=minute*60000000ULL;
	job.history.end_us=(minute+1)*60000000ULL; job.history.duration_us=60000000ULL; job.history.closed=1;
	job.history.totals.accounted=job.history.totals.seen=5;
	job.history.protocol.requests=job.history.protocol.outcomes[0]=5;
	return job;
}

static void
test_source_transactions_retention_drain(void)
{
	fresh(); struct flush_job job=source_job("rollback",100);
	assert(db_exec("CREATE TRIGGER reject_source BEFORE INSERT ON source_history BEGIN SELECT RAISE(ABORT,'source fixture'); END")==0);
	assert(db_write_job(&job)==-1 && value("SELECT COUNT(*) FROM source_minute")==0 && value("SELECT COUNT(*) FROM traffic")==0);
	assert(value("SELECT COUNT(*) FROM source_rows")==0 && value("SELECT COUNT(*) FROM capture_minute")==0);
	assert(db_exec("DROP TRIGGER reject_source")==0);
	history_session.db_writer_context.queue.cancel_requested=1; assert(db_write_job(&job)==-1 && value("SELECT COUNT(*) FROM source_rows")==0);
	history_session.db_writer_context.queue.cancel_requested=0; assert(db_write_job(&job)==0);
	assert(value("SELECT complete*source_coverage FROM capture_minute")==1); free(job.sources);
	job=source_job("mismatch",101); job.history.protocol.requests=6;
	assert(db_write_job(&job)==0 && value("SELECT source_coverage FROM capture_minute WHERE minute=101")==0); free(job.sources);
	uint64_t cutoff=now_minute()-RETENTION_MINUTES;
	job=source_job("expired",cutoff-1); assert(db_write_job(&job)==0); free(job.sources);
	job=source_job("retained",cutoff); assert(db_write_job(&job)==0); free(job.sources);
	assert(purge_old()==0 && value("SELECT COUNT(*) FROM source_rows")==1);
	assert(value("SELECT COUNT(*) FROM capture_session WHERE session_id='expired'")==0);
	assert(value("SELECT COUNT(*) FROM capture_run WHERE session_id='expired'")==0);
	assert(value("SELECT COUNT(*) FROM capture_run WHERE session_id='retained'")==1);
	fresh();
	for(uint64_t i=0;i<3;i++) { struct flush_job drain = source_job("drain",now_minute()+i); if (i == 2) { drain.history.session_closed=1; drain.history.duration_us=40000000ULL; drain.history.end_us=drain.history.start_us+40000000ULL; } assert(db_writer_queue_enqueue(&history_session.db_writer_context.queue, &drain) == 0); }
	db_writer_context_set_processor(&history_session.db_writer_context, session_flush_process, &history_session); assert(db_writer_start(&history_session.db_writer_context.queue, db_writer_worker, &history_session.db_writer_context)==0);
	assert(db_shutdown(1000)==0 && history_session.flush_successes==3 && history_session.db_writer_context.queue.count==0);
	assert(value("SELECT COUNT(*) FROM source_rows")==3 && value("SELECT SUM(client_requests) FROM source_rows")==15);
	assert(value("SELECT closed FROM capture_session WHERE session_id='drain'")==1);
	assert(value("SELECT complete FROM capture_minute WHERE minute=(SELECT MAX(minute) FROM capture_minute)")==0);
	assert(value("SELECT source_coverage FROM capture_minute WHERE minute=(SELECT MAX(minute) FROM capture_minute)")==1);
	fresh(); struct flush_job cancelled = source_job("cancelled",now_minute());
	db_writer_context_set_processor(&history_session.db_writer_context, session_flush_process, &history_session); assert(db_writer_start(&history_session.db_writer_context.queue, db_writer_worker, &history_session.db_writer_context)==0);
	ts_mutex_lock(&history_session.db_writer_context.queue.lock);
	history_session.db_writer_context.queue.cancel_requested=1; assert(db_writer_queue_enqueue(&history_session.db_writer_context.queue, &cancelled) == 0);
	ts_mutex_unlock(&history_session.db_writer_context.queue.lock);
	struct db_writer_result cancellation_result;
	int drain_rc = db_shutdown_with_result(1000, &cancellation_result);
	if (drain_rc != 0 || cancellation_result.discarded != 1 || cancellation_result.lost_packets != 5 || history_session.db_writer_context.queue.count != 0)
		fprintf(stderr, "cancelled drain mismatch rc=%d jobs=%llu packets=%llu queue=%zu result_discarded=%llu result_lost=%llu\n", drain_rc,
		    (unsigned long long)history_session.db_jobs_dropped, (unsigned long long)history_session.db_packets_lost, history_session.db_writer_context.queue.count,
		    (unsigned long long)cancellation_result.discarded, (unsigned long long)cancellation_result.lost_packets);
	assert(drain_rc==0 && cancellation_result.discarded==1 && cancellation_result.lost_packets==5 && history_session.db_writer_context.queue.count==0);
	assert(value("SELECT COUNT(*) FROM source_rows")==0);
}

static void
test_empty_source_report(void)
{
	fresh(); db_close(); char path[]="/tmp/ntpgeo-source-empty.XXXXXX";
	int fd=mkstemp(path); assert(fd>=0); close(fd); strlcpy(options.db_path,path,sizeof(options.db_path)); assert(db_open()==0);
	for(uint64_t minute=30000;minute<30060;minute++) period_row("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",minute,1,1);
	db_close(); char text[8192]; population_text(1,1,text,sizeof(text));
	assert(strstr(text,"address uniques=0") && strstr(text,"Source coverage: complete") && !strstr(text,"Legacy fallback"));
	strlcpy(options.population_session,"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",sizeof(options.population_session));
	population_text(1,1,text,sizeof(text));
	assert(strstr(text,"N/A incomplete") && !strstr(text,"Legacy fallback")); options.population_session[0]='\0'; unlink(path);
}

static void
test_minute_fields(void)
{
	struct sockaddr_in sa={0}; sa.sin_family=AF_INET; sa.sin_addr.s_addr=htonl(0xc0000201);
	strlcpy(options.asn_mode,"off",sizeof(options.asn_mode)); accounting.mem_minute=now_minute();
	int slot=accounting_live_country_slot(&accounting, "US"); assert(slot>=0); accounting.live_mem[slot].total=1;
	capture_state.io.handle=pcap_open_dead(DLT_EN10MB,512); assert(capture_state.io.handle!=NULL); capture_state.io.dlt=DLT_EN10MB;
	accounting.packet_mono_tick=1000; accounting.packet_timestamp=100; polls.packet_poll_late=0;
	accounting_track_source(&accounting, (struct sockaddr *)&sa,"US",time(NULL),1,4);
	struct live_source *source=accounting_source_for(&accounting, (struct sockaddr *)&sa); assert(source && source->minute_client_requests==1 && source->minute_version_mask==8);
	accounting.packet_mono_tick=1064; accounting.packet_timestamp=164;
	accounting_track_source(&accounting, (struct sockaddr *)&sa,"US",time(NULL),0,2); assert(source->minute_client_requests==1 && source->minute_version_mask==10);
	source->minute=accounting.mem_minute-1; accounting.packet_mono_tick=1128; accounting.packet_timestamp=228;
	accounting_track_source(&accounting, (struct sockaddr *)&sa,"US",time(NULL),1,1);
	assert(source->minute_client_requests==1 && source->minute_client_first==228 && source->minute_client_last==228 && source->minute_version_mask==1);
	assert(source->interval_count==1 && source->minute_first_interval_prev==100 && source->minute_first_interval==128);
	pcap_close(capture_state.io.handle); capture_state.io.handle=NULL; live_source_dispose();
}

int
main(void)
{
	test_migration_and_snapshot(); test_migrated_legacy_fallback(); test_window_weights_filters(); test_boundaries_formats();
	test_source_transactions_retention_drain(); test_empty_source_report(); test_schema2_upgrade(); test_minute_fields();
	printf("ntpgeo session source-history tests passed: schema3 layout/legacy-fallback/restart/replacement/filter/window/weights/model/rollback/retention/final-drain/empty/minute metadata; source=%llu snapshot=%llu source-result=%llu bytes\n",
	    (unsigned long long)sizeof(struct live_source),(unsigned long long)sizeof(struct analysis_result),(unsigned long long)sizeof(struct source_history_result));
	db_close(); return 0;
}
