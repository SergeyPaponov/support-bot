// Shared by masking and policy enforcement. Keep operational counters and status fields usable.
export const normalizedKey = (key: string) => key.toLowerCase().replace(/[^a-z0-9]/g, '');
const aliases = new Set([
  'authorization','proxyauthorization','auth','password','passwd','pwd','pswd','pass','passphrase',
  'user','username','clientid','clientsecret','clientassertion','accesstoken','refreshtoken','idtoken',
  'token','apikey','accesskey','privatekey','sessionid','session','sid','cookie','setcookie','cookies',
  'bearer','jwt','credential','credentials','pin','cvv','cvc','secret','signature','csrf','xsrf',
]);
const technical = new Set(['tokentype','tokencount','maxtokens','authorizationstatus','authenticationstatus']);
export const technicalField = (key: string) => technical.has(normalizedKey(key));
export function credentialField(key: string) {
  const name = normalizedKey(key);
  if (technical.has(name)) return false;
  return /^(?:password|passwd|clientsecret|privatekey|apikey|accesskey|accesstoken|refreshtoken|sessionid|cookie|credential|authorization)(?:value|hash|data|header|raw|key)$/.test(name) ||
    aliases.has(name) || (name.startsWith('x') && aliases.has(name.slice(1))) ||
    /(?:token|password|passwd|secret|apikey|accesskey|privatekey|credential|credentials|cookie|authorization|clientassertion|sessionid|passphrase)$/.test(name);
}
