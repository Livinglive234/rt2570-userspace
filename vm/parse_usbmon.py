import sys, collections
# usbmon text: tag ts S Co:bus:dev:ep s bmRT bReq wValue wIndex wLength len = data...
writes=[]; seen_bulk_out=False; first_bulk_idx=None
for line in open(sys.argv[1]):
    f=line.split()
    if len(f)<5 or f[2]!='S': continue
    if f[3].startswith('Bo:') and first_bulk_idx is None: first_bulk_idx=len(writes)
    if not f[3].startswith('Co:') or f[4]!='s': continue
    bm,req,wv,wi,wl=f[5],int(f[6],16),int(f[7],16),int(f[8],16),int(f[9],16)
    if bm!='40': continue
    data=b''
    if '=' in f: data=bytes.fromhex(''.join(f[f.index('=')+1:]))
    if req==6:   # MULTI_WRITE: wIndex = register, data = little-endian words
        for k in range(0,len(data)-1,2): writes.append(('reg',wi+k,data[k]|data[k+1]<<8))
    else: writes.append(('req',req,wv,wi))
print("vendor OUT events:",len(writes),"first bulk-out (TX) after event",first_bulk_idx)
for w in writes[:6]: print(" ",w)
final=collections.OrderedDict()
for w in writes:
    if w[0]=='reg': final[w[1]]=w[2]
print("final register values written by Linux:")
for r in sorted(final): 
    if r<0x4d0: print("  %04x=%04x"%(r,final[r]))
import json; json.dump({'writes':writes,'final':{hex(k):v for k,v in final.items()}},open('linux-writes.json','w'))
