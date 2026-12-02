import {supabaseConfig} from './supabase-config.js';
const endpoint=supabaseConfig.url+'/auth/v1';
async function request(path,body,token){
 const response=await fetch(endpoint+path,{method:'POST',headers:{apikey:supabaseConfig.publishableKey,'Content-Type':'application/json',...(token?{Authorization:'Bearer '+token}:{})},body:JSON.stringify(body)});
 const data=await response.json().catch(()=>({}));
 if(!response.ok)throw new Error(data.msg||data.message||'Falha na autenticação');
 return data;
}
// Session remains in memory until account-partitioned storage is implemented.
let session=null,refreshing=null,generation=0;
export async function signIn(email,password){
 if(session)throw new Error('Encerre a sessão atual primeiro.');
 const epoch=++generation;
 const next=await request('/token?grant_type=password',{email,password});
 if(epoch!==generation)throw new Error('Sessão cancelada');
 session=next;
 return {id:session.user.id,email:session.user.email};
}
export async function signOut(){
 const token=session?.access_token;
 generation++;session=null;refreshing=null;
 if(token)await request('/logout',{},token);
}
export function currentUser(){return session?{id:session.user.id,email:session.user.email}:null;}
export async function getAccessToken(){
 if(!session)throw new Error('Faça login novamente');
 if(Number(session.expires_at)*1000>Date.now()+60000)return session.access_token;
 if(!refreshing){
  const epoch=generation,token=session.refresh_token;
  const task=request('/token?grant_type=refresh_token',{refresh_token:token}).then(next=>{
   if(epoch!==generation||!session)throw new Error('Sessão encerrada');
   session=next;return next.access_token;
  }).finally(()=>{if(refreshing===task)refreshing=null});
  refreshing=task;
 }
 return refreshing;
}
