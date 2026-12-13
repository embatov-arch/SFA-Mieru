#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#define CAPACITY 400000
#define PAYLOAD 1100
#define STAGES 25
#define APP_OFFER 0
#define APP_SEND 1
#define APP_RECV 24
#define BATCH 64
#define SLOTS 3000
static uint32_t *trace;
static int64_t epoch;
static void fail(const char *s){perror(s);exit(1);}
static int64_t ns(clockid_t c){struct timespec t;if(clock_gettime(c,&t))fail("clock");return (int64_t)t.tv_sec*1000000000+t.tv_nsec;}
static void mark(int stage,uint32_t id){if(id>=CAPACITY)return;int64_t t=(ns(CLOCK_REALTIME)-epoch)/1000+1;if(t<=0||t>UINT32_MAX){fprintf(stderr,"clock out of range\n");exit(1);}uint32_t *p=trace+stage*CAPACITY+id;if(!*p)*p=(uint32_t)t;}
static void inittrace(void){const char *p=getenv("MQ_TRACE_FILE"),*e=getenv("MQ_TRACE_EPOCH");if(!p||!e)exit(2);epoch=strtoll(e,NULL,10);int fd=open(p,O_CREAT|O_TRUNC|O_RDWR,0600);if(fd<0)fail("open trace");size_t size=(size_t)CAPACITY*STAGES*4;if(ftruncate(fd,size))fail("truncate");trace=mmap(NULL,size,PROT_READ|PROT_WRITE,MAP_SHARED,fd,0);if(trace==MAP_FAILED)fail("mmap");close(fd);}
static void sleepuntil(int64_t at){struct timespec t={.tv_sec=at/1000000000,.tv_nsec=at%1000000000};int r;do{r=clock_nanosleep(CLOCK_MONOTONIC,TIMER_ABSTIME,&t,NULL);}while(r==EINTR);if(r){errno=r;fail("sleep");}}
static void sendflow(int fd){
 char payload[BATCH][PAYLOAD];struct iovec iov[BATCH];struct mmsghdr msg[BATCH];memset(msg,0,sizeof msg);
 for(int i=0;i<BATCH;i++){memset(payload[i],0x57,PAYLOAD);memcpy(payload[i],"MQTRACE1",8);iov[i]=(struct iovec){payload[i],PAYLOAD};msg[i].msg_hdr.msg_iov=&iov[i];msg[i].msg_hdr.msg_iovlen=1;}
 uint32_t offered=0,sent=0,skipped=0;int64_t start=ns(CLOCK_MONOTONIC)+100000000;uint32_t id=0;
 for(int slot=0;slot<SLOTS;slot++){
   int64_t at=start+(int64_t)slot*1000000;sleepuntil(at);
   uint32_t end=(uint64_t)(slot+1)*125000/PAYLOAD;
   if(ns(CLOCK_MONOTONIC)>at+2000000){skipped+=end-id;id=end;continue;}
   while(id<end){unsigned n=end-id;if(n>BATCH)n=BATCH;for(unsigned i=0;i<n;i++){uint32_t x=id+i;memcpy(payload[i]+8,&x,4);mark(APP_OFFER,x);}offered+=n;
     int r;do{r=sendmmsg(fd,msg,n,MSG_DONTWAIT);}while(r<0&&errno==EINTR);
     if(r<0){if(errno!=EAGAIN&&errno!=ENOBUFS&&errno!=ENOMEM)fail("sendmmsg");r=0;}
     for(int i=0;i<r;i++){mark(APP_SEND,id+i);}sent+=(unsigned)r;id+=n;
   }
 }
 printf("SOURCE intended=%u offered=%u accepted=%u skipped_late=%u elapsed_ms=%.3f\n",id,offered,sent,skipped,(ns(CLOCK_MONOTONIC)-start)/1e6);fflush(stdout);
}
static void recvflow(int fd){char payload[BATCH][2048];struct iovec iov[BATCH];struct mmsghdr msg[BATCH];memset(msg,0,sizeof msg);for(int i=0;i<BATCH;i++){iov[i]=(struct iovec){payload[i],sizeof payload[i]};msg[i].msg_hdr.msg_iov=&iov[i];msg[i].msg_hdr.msg_iovlen=1;}
 int64_t until=ns(CLOCK_MONOTONIC)+5500000000LL;unsigned count=0;while(ns(CLOCK_MONOTONIC)<until){int r=recvmmsg(fd,msg,BATCH,MSG_DONTWAIT,NULL);if(r<0){if(errno==EINTR)continue;if(errno==EAGAIN){struct pollfd p={fd,POLLIN,0};poll(&p,1,20);continue;}fail("recvmmsg");}for(int i=0;i<r;i++)if(msg[i].msg_len==PAYLOAD&&!memcmp(payload[i],"MQTRACE1",8)){uint32_t id;memcpy(&id,payload[i]+8,4);mark(APP_RECV,id);count++;}}
 printf("DEST datagrams=%u\n",count);fflush(stdout);
}
int main(int argc,char **argv){if(argc!=4){fprintf(stderr,"usage: traffic client|endpoint up|down address\n");return 2;}inittrace();int endpoint=!strcmp(argv[1],"endpoint"),up=!strcmp(argv[2],"up");int fd=socket(AF_INET,SOCK_DGRAM,0);if(fd<0)fail("socket");int buf=4*1024*1024;setsockopt(fd,SOL_SOCKET,SO_RCVBUF,&buf,sizeof buf);setsockopt(fd,SOL_SOCKET,SO_SNDBUF,&buf,sizeof buf);struct sockaddr_in a={.sin_family=AF_INET,.sin_port=htons(15555)};if(inet_pton(AF_INET,argv[3],&a.sin_addr)!=1)return 2;
 if(endpoint){if(bind(fd,(void*)&a,sizeof a))fail("bind");puts("READY_LISTEN");fflush(stdout);struct pollfd p={fd,POLLIN,0};if(poll(&p,1,12000)<=0){fprintf(stderr,"hello timeout\n");return 3;}char hello[64];socklen_t n=sizeof a;ssize_t k=recvfrom(fd,hello,sizeof hello,0,(void*)&a,&n);if(k!=5||memcmp(hello,"HELLO",5)){fprintf(stderr,"bad hello\n");return 3;}if(connect(fd,(void*)&a,n))fail("connect peer");if(send(fd,"READY",5,0)!=5)fail("ready");}
 else {int64_t setup=ns(CLOCK_MONOTONIC);if(connect(fd,(void*)&a,sizeof a))fail("connect target");int ok=0;for(int i=0;i<30&&!ok;i++){if(send(fd,"HELLO",5,0)!=5)fail("hello");struct pollfd p={fd,POLLIN,0};if(poll(&p,1,300)>0){char b[64];ssize_t r=recv(fd,b,sizeof b,0);if(r==5&&!memcmp(b,"READY",5))ok=1;}}if(!ok){fprintf(stderr,"ready timeout\n");return 3;}printf("MQSETUP ready_us=%lld\n",(long long)((ns(CLOCK_MONOTONIC)-setup)/1000));fflush(stdout);}
 if((!endpoint&&up)||(endpoint&&!up)){sleepuntil(ns(CLOCK_MONOTONIC)+200000000);sendflow(fd);}else recvflow(fd);close(fd);return 0;}
