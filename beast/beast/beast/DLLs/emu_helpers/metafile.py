from struct import pack, unpack_from, iter_unpack
from .handles import HandleOperationError

LIMIT = 16 * 1024 * 1024

def require(test, message, code=13):
    if not test:
        raise HandleOperationError(0xC000000D, message, code)

def words(raw, pos, fmt):
    from struct import calcsize
    require(0 <= pos <= len(raw)-calcsize('<'+fmt), 'truncated metafile field')
    return unpack_from('<'+fmt, raw, pos)

def span(raw, pos, count):
    require(0 <= pos <= len(raw) and 0 <= count <= len(raw)-pos, 'invalid metafile offset or count')
    return raw[pos:pos+count]

def envelope(rects):
    if not rects:
        return 0,0,0,0
    return (min(r[0] for r in rects),min(r[1] for r in rects),
            max(r[2] for r in rects),max(r[3] for r in rects))

def drawBounds(op):
    if op[0] == 'fill':
        return envelope(op[1])
    if op[0] == 'line':
        (x,y),(u,v) = op[1:3]
        return min(x,u),min(y,v),max(x,u)+1,max(y,v)+1
    _,(x,y),text,font,fg,bg,mode,adv = op
    height,width = words(font,0,'ii')
    return x,y,x+sum(adv),y+max(1,abs(height) or 16)

def frameFor(bounds):
    return tuple(round(n*2540/96) for n in bounds)

def emfRecord(kind, payload=b''):
    size = (len(payload)+11)&~3
    return pack('<II',kind,size)+payload+bytes(size-8-len(payload))

def wmfRecord(kind, payload=b''):
    size = (len(payload)+7)&~1
    return pack('<IH',size//2,kind)+payload+bytes(size-6-len(payload))

def parse(raw, enhanced):
    require(0 < len(raw) <= LIMIT,'invalid metafile size')
    if enhanced:
        kind,header = words(raw,0,'II')
        require(kind==1 and 88<=header<=len(raw) and header%4==0,'invalid EMF header')
        magic,version,total,count,slots = words(raw,40,'IIIIH')
        require(magic==0x464d4520 and total==len(raw) and version>=0x10000 and slots>=1,'invalid EMF description')
        n,off = words(raw,60,'II')
        if n:
            require(off>=88 and off%2==0 and off+n*2<=header,'invalid EMF description range')
        cursor=0
    else:
        kind,header,version,total,slots,maxrec,reserved=words(raw,0,'HHHIHIH')
        require(kind in (1,2) and header==9 and version in (0x100,0x300) and total*2==len(raw),'invalid WMF header')
        cursor=18
    records=[]
    while cursor<len(raw):
        require(len(records)<131072,'too many metafile records',8)
        if enhanced:
            kind,size=words(raw,cursor,'II')
            require(size>=8 and size%4==0,'invalid EMF record size')
        else:
            size,kind=words(raw,cursor,'IH')
            size*=2
            require(size>=6,'invalid WMF record size')
        record=span(raw,cursor,size)
        records.append((kind,record))
        cursor+=size
        if kind==(14 if enhanced else 0):
            require(cursor==len(raw),'data follows metafile EOF')
            break
    require(records and records[-1][0]==(14 if enhanced else 0),'missing metafile EOF')
    if enhanced:
        eof=records[-1][1]
        require(len(records)==count and len(eof)>=20 and words(eof,len(eof)-4,'I')[0]==len(eof),'invalid EMF record count or EOF')
        n,offset=words(eof,8,'II')
        require(n==words(raw,68,'I')[0] and (not n or offset>=16 and offset+n*4<=len(eof)-4),'invalid EMF palette')
    return records

def encode(ops,enhanced,frame=None,description=b'',mapping=8):
    bounds=envelope([drawBounds(op) for op in ops])
    if enhanced:
        frame=frame if frame is not None else frameFor(bounds)
        records=[]
        def emit(kind, data=b''):
            records.append(emfRecord(kind,data))
        for op in ops:
            if op[0]=='line':
                _,a,b,style,width,color=op
                emit(38,pack('<IIiiI',1,style,width,0,color))
                emit(37,pack('<I',1))
                emit(27,pack('<2i',*a))
                emit(54,pack('<2i',*b))
                emit(37,pack('<I',0x80000007))
            elif op[0]=='fill':
                _,boxes,color=op
                emit(39,pack('<4I',1,0,color,0))
                rect=pack('<4i',*envelope(boxes))
                region=pack('<4I',32,1,len(boxes),len(boxes)*16)+rect+b''.join(pack('<4i',*b) for b in boxes)
                emit(71,rect+pack('<2I',len(region),1)+region)
            else:
                _,point,text,font,fg,bg,mode,adv=op
                emit(82,pack('<I',1)+font.ljust(320,bytes(1)))
                emit(37,pack('<I',1))
                emit(24,pack('<I',fg));emit(25,pack('<I',bg));emit(18,pack('<I',mode))
                raw=text.encode('utf-16-le','surrogatepass')
                dxoff=(76+len(raw)+3)&~3
                emit(84,pack('<4iIff2i3I4iI',*drawBounds(op),1,1.0,1.0,*point,len(raw)//2,76,0,0,0,0,0,dxoff)+raw+bytes(dxoff-76-len(raw))+b''.join(pack('<i',v) for v in adv))
                emit(37,pack('<I',0x8000000d))
            emit(40,pack('<I',1))
        emit(14,pack('<III',0,16,20))
        empty=(0,0,-1,-1)
        bbox=(bounds[0],bounds[1],bounds[2]-1,bounds[3]-1) if ops else empty
        hsize=(108+len(description)+3)&~3
        header=pack('<2I8i4I2H3I4i3I2i',1,hsize,*bbox,*frame,0x464d4520,0x10000,
                    hsize+sum(map(len,records)),len(records)+1,2,0,len(description)//2,
                    108 if description else 0,0,960,960,254,254,0,0,0,254000,254000)
        return (header+description).ljust(hsize,bytes(1))+b''.join(records)
    records=[]
    def emit(kind, fmt='', *args):
        records.append(wmfRecord(kind,pack('<'+fmt,*args)))
    def select(obj):
        emit(0x12d,'H',obj)
    def xy(kind,point):
        x,y=point
        require(min(x,y)>=-32768 and max(x,y)<=32767,'coordinates exceed WMF range',50)
        emit(kind,'hh',y,x)
    require(mapping in (1,8,7),'unsupported WMF mapping mode',50)
    emit(0x103,'h',mapping)
    if mapping in (7,8):
        logical=tuple(round(v*96/2540) for v in frame) if frame else bounds
        xy(0x20b,logical[:2]);xy(0x20c,(max(1,logical[2]-logical[0]),max(1,logical[3]-logical[1])))
    for op in ops:
        if op[0]=='line':
            _,a,b,style,width,color=op
            require(0<=width<=32767,'pen width exceeds WMF range',50)
            emit(0x2fa,'HhhI',style,width,0,color);select(0)
            xy(0x214,a);xy(0x213,b);select(0x8007)
        elif op[0]=='fill':
            _,boxes,color=op
            emit(0x2fc,'HIH',0,color,0);select(0);select(0x8008)
            for box in boxes:
                require(min(box)>=-32768 and max(box)<=32767,'rectangle exceeds WMF range',50)
                l,t,r,b=box
                emit(0x41b,'4h',b,r,t,l)
            select(0x8000)
        else:
            _,(x,y),text,font,fg,bg,mode,adv=op
            try:
                ansi=text.encode('cp1252')
                face=font[28:92].decode('utf-16-le').split('\0')[0].encode('cp1252')
            except UnicodeError:
                require(False,'text cannot be represented in the WMF code page',50)
            nums=words(font,0,'5i')
            require(all(-32768<=v<=32767 for v in (*nums,x,y,*adv)) and len(ansi)<=32767,'WMF text fields exceed range',50)
            records.append(wmfRecord(0x2fb,pack('<5h',*nums)+font[20:28]+face[:31].ljust(32,bytes(1))))
            select(0);emit(0x209,'I',fg);emit(0x201,'I',bg);emit(0x102,'H',mode)
            records.append(wmfRecord(0xa32,pack('<hhHH',y,x,len(ansi),0)+ansi+bytes(len(ansi)%2)+b''.join(pack('<h',v) for v in adv)))
            select(0x800d)
        emit(0x1f0,'H',0)
    emit(0)
    total=18+sum(map(len,records))
    return pack('<HHHIHIH',1,9,0x300,total//2,1,max(map(len,records))//2,0)+b''.join(records)

def decode(raw, enhanced):
    recs=parse(raw,enhanced)
    defaultFont=pack('<5i8B',16,8,0,0,400,0,0,0,0,0,0,0,0)+'Arial'.encode('utf-16-le').ljust(64,bytes(1))
    stock={0:('brush',0xffffff),1:('brush',0xc0c0c0),2:('brush',0x808080),3:('brush',0x404040),4:('brush',0),5:('brush',None),6:('pen',0,0,0xffffff),7:('pen',0,0,0),8:('pen',5,0,0)}
    stock.update({i:('font',defaultFont) for i in (10,11,12,13,14,16,17)})
    from heapq import heappop, heappush
    freeSlots=[];nextSlot=0
    objects={}
    state={'pos':(0,0),'pen':stock[7], 'brush':stock[0],'font':stock[13],'fg':0,'bg':0xffffff,'mode':2}
    ops=[]; saved=[]; logical=None; origin=(0,0); expanded=0
    def handle(i):
        flag=0x80000000 if enhanced else 0x8000
        obj=stock.get(i^flag) if i&flag else objects.get(i)
        require(obj is not None,'invalid metafile object reference')
        return obj
    mappingState={'mode':1,'origin':(0,0),'view':(0,0),'windowExtent':(1,1),'viewportExtent':(1,1)}
    for k,rec in recs:
        firstOp=len(ops)
        data=rec[8 if enhanced else 6:]
        def f(fmt,pos=0):return words(data,pos,fmt)
        def store(obj):
            nonlocal nextSlot
            if enhanced:
                i,=f('I')
                require(0<i<words(raw,56,'H')[0] and i not in objects,'invalid EMF object slot')
            else:
                if freeSlots:i=heappop(freeSlots)
                else:i=nextSlot;nextSlot+=1
                require(i<words(raw,10,'H')[0],'invalid WMF object count')
            objects[i]=obj
        if k in ((1,14) if enhanced else (0,)):continue
        if k==(38 if enhanced else 0x2fa):
            style,width,_,color=f('IiiI',4) if enhanced else f('HhhI')
            require(style in range(6),'unsupported metafile pen',50)
            store(('pen',style,abs(width),color))
        elif k==(39 if enhanced else 0x2fc):
            style,color,hatch=f('III',4) if enhanced else f('HIH')
            require(style in (0,1),'unsupported metafile brush',50)
            store(('brush',color if not style else None))
        elif k==(82 if enhanced else 0x2fb):
            if enhanced:font=span(data,4,92)
            else:
                nums=f('5h');face=span(data,18,len(data)-18).split(b'\0')[0].decode('cp1252','replace')
                font=pack('<5i',*nums)+span(data,10,8)+face.encode('utf-16-le')[:62].ljust(64,bytes(1))
            store(('font',font))
        elif k==(37 if enhanced else 0x12d):
            obj=handle(f('I' if enhanced else 'H')[0]);state[obj[0]]=obj
        elif k==(40 if enhanced else 0x1f0):
            i=f('I' if enhanced else 'H')[0]
            require(i in objects,'invalid metafile deletion');del objects[i]
            if not enhanced:heappush(freeSlots,i)
        elif k in ((27,54) if enhanced else (0x214,0x213)):
            point=f('ii') if enhanced else f('hh')[::-1]
            if k in (54,0x213):
                ops.append(('line',state['pos'],point,*state['pen'][1:]))
            state['pos']=point
        elif enhanced and k==71:
            size,brush=f('II',16);r=span(data,24,size);h,kind,count,n=words(r,0,'4I')
            require(h==32 and kind==1 and n==count*16 and len(r)==32+n,'invalid region record')
            obj=handle(brush);require(obj[0]=='brush','invalid region brush')
            if obj[1] is not None:ops.append(('fill',list(iter_unpack('<4i',r[32:])),obj[1]))
        elif k==(43 if enhanced else 0x41b):
            box=f('4i') if enhanced else f('4h')[::-1]
            if state['brush'][1] is not None:ops.append(('fill',[box],state['brush'][1]))
            if state['pen'][1]!=5:
                l,t,r,b=box;points=[(l,t),(r-1,t),(r-1,b-1),(l,b-1),(l,t)]
                ops.extend(('line',a,b,*state['pen'][1:]) for a,b in zip(points,points[1:]))
        elif k in ((18,24,25) if enhanced else (0x102,0x209,0x201)):
            name='mode' if k in (18,0x102) else 'fg' if k in (24,0x209) else 'bg'
            state[name]=f('H' if k==0x102 else 'I')[0]
        elif k==(84 if enhanced else 0xa32):
            if enhanced:
                x,y,n,off,flags=words(rec,36,'iiIII');d,=words(rec,72,'I')
                require(off>=76 and not flags,'unsupported EMF text layout',50)
                text=span(rec,off,n*2).decode('utf-16-le','surrogatepass')
                advances=[v[0] for v in iter_unpack('<i',span(rec,d,n*4))] if d else []
            else:
                y,x,n,flags=f('hhHH');require(not flags,'unsupported WMF text layout',50)
                text=span(data,8,n).decode('cp1252','replace');off=8+n+n%2
                advances=[v[0] for v in iter_unpack('<h',span(data,off,n*2))] if len(data)>off else []
            if not advances:
                h,w=words(state['font'][1],0,'ii')
                advances=[max(1,abs(w) or abs(h)//2 or 8)]*n
            ops.append(('text',(x,y),text,state['font'][1],state['fg'],state['bg'],state['mode'],advances))
        elif enhanced and k in (9,10,11,12,17):
            if k==17:
                mode=f('i')[0];require(mode in (1,7,8),'unsupported EMF mapping mode',50)
                mappingState['mode']=mode
            else:
                pair=f('ii')
                if k in (9,11):require(all(pair),'zero mapping extent')
                mappingState[{9:'windowExtent',10:'origin',11:'viewportExtent',12:'view'}[k]]=pair
        elif enhanced and k==22:
            require(f('I')[0]==0,'unsupported input metafile text alignment',50)
        elif enhanced and k==20:
            require(f('I')[0]==13,'unsupported input metafile pen mix',50)
        elif enhanced and k==70:
            n=f('I')[0];comment=span(data,4,n)
            require(not comment.startswith(b'GDIC'),'embedded public GDI comment is unsupported',50)
        elif k==(33 if enhanced else 0x1e):
            require(len(saved)<256,'metafile save stack limit',8);saved.append((dict(state),dict(mappingState)))
        elif k==(34 if enhanced else 0x127):
            depth,=f('i' if enhanced else 'h');require(depth==-1 and saved,'unsupported DC restore',50);state,mappingState=saved.pop()
        elif not enhanced and k in (0x103,0x20b,0x20c):
            require(not ops,'midstream mapping changes are unsupported',50)
            if k==0x103:require(f('h')[0] in (1,7,8),'unsupported WMF mapping mode',50)
            elif k==0x20b:origin=f('hh')[::-1]
            else:
                w,h=f('hh')[::-1];require(w>0 and h>0,'unsupported WMF window extent',50)
                logical=(*origin,origin[0]+w,origin[1]+h)
        else:
            require(False,'unsupported metafile record '+hex(k),50)
        if enhanced and len(ops)>firstOp:
            ox,oy=mappingState['origin'];vx,vy=mappingState['view']
            w,h=mappingState['windowExtent'] if mappingState['mode']!=1 else (1,1)
            vw,vh=mappingState['viewportExtent'] if mappingState['mode']!=1 else (1,1)
            if (ox,oy,w,h)!=(vx,vy,vw,vh):
                ops[firstOp:]=scaled(ops[firstOp:],(ox,oy,ox+w,oy+h),(vx,vy,vx+vw,vy+vh))
        require(len(ops)<131072,'metafile operation limit',8)
    return ops, logical

from ... import windowMessages
from .sharem_filesystem import FileOperationError, fileSystemFor

class GdiRecords:
    def __init__(self, uc, em):
        from .emuSubsystems import DisplayObjects
        self.uc,self.em,self.display=uc,em,DisplayObjects.forProcess(em)

    def read(self,p,n):
        from .emuSubsystems import checkVirtualBuffer
        require(n<=LIMIT,'metafile buffer exceeds limit',8)
        if not n:return b''
        checkVirtualBuffer(self.uc,self.em,p,n,1)
        return bytes(self.uc.mem_read(p,n))

    def write(self,p,data):
        from .emuSubsystems import checkVirtualBuffer
        if data:
            checkVirtualBuffer(self.uc,self.em,p,len(data),2)
            self.uc.mem_write(p,data)

    def path(self,p,wide):
        from .emuSubsystems import WindowsText
        return WindowsText(self.em).read(self.uc,p,wide).decode('utf-16-le' if wide else 'cp1252','replace')

    def file(self,path,raw=None):
        fs=fileSystemFor(self.em)
        require(fs.rootDir is not None,'guest filesystem unavailable',3)
        try:
            if raw is None:return bytes(fs.readFileBytes(path)[1])
            fs.writeFileBytes(path,raw)
        except FileOperationError as exc:
            require(False,str(exc),exc.code)
        except (FileNotFoundError,IsADirectoryError,PermissionError,ValueError):
            require(False,'metafile virtual file operation failed',2 if raw is None else 3)

    def drop(self,handle,kind):
        obj=self.display.get(handle,kind)
        if obj.get('stock'):return 0
        return self.display.delete(handle)

    def value(self,handle,enhanced):
        return self.display.get(handle,'emf' if enhanced else 'wmf')['bits']

    def createHandle(self,raw,enhanced,path=None):
        parse(raw,enhanced)
        if path:self.file(path,raw)
        return self.display.create('emf' if enhanced else 'wmf',{'bits':raw})

    def begin(self,enhanced,wide,ref,p,rect=0,desc=0):
        if ref:self.display.get(ref,'dc')
        frame=words(self.read(rect,16),0,'4i') if rect else None
        path=self.path(p,wide) if p else None
        description=b''
        if desc:
            unit=2 if wide else 1
            for i in range(2048):
                value=self.read(desc+i*unit,unit)
                description+=value
                if description.endswith(bytes(unit*2)) and (not wide or value==bytes(2) and description[-4:-2]==bytes(2)):break
            else:require(False,'unterminated metafile description',87)
            if not wide:description=description.decode('cp1252','replace').encode('utf-16-le')
        dc=self.display.dc(self.uc,compatible=-1)
        self.display.get(dc,'dc')['recording']=dict(enhanced=enhanced,ops=[],frame=frame,path=path,description=description)
        return dc

    def close(self,dc,enhanced):
        target=self.display.get(dc,'dc')
        state=target.get('recording')
        require(state is not None and state['enhanced']==enhanced,'invalid recording DC',6)
        raw=encode(state['ops'],enhanced,state['frame'],state['description'])
        h=self.createHandle(raw,enhanced,state['path'])
        target.pop('recording')
        self.display.delete(dc,True)
        return h

    def bits(self,h,n,p,enhanced,header=False):
        raw=self.value(h,enhanced)
        if header:raw=raw[:words(raw,4,'I')[0]]
        if not p:return len(raw)
        if not header and n<len(raw):return 0
        part=raw[:n];self.write(p,part)
        return len(part)

    def palette(self,h,n,p):
        raw=self.value(h,True)
        count=words(raw,68,'I')[0]
        if not p or not count:return count
        size=words(raw,len(raw)-4,'I')[0]
        pos=words(raw,len(raw)-size+12,'I')[0]+len(raw)-size
        count=min(n,count);self.write(p,span(raw,pos,count*4));return count

    def convert(self,h,n,p,mode,dc):
        self.display.get(dc,'dc')
        raw=self.value(h,True);ops,_=decode(raw,True)
        data=encode(ops,False,words(raw,24,'4i'),mapping=mode)
        if not p:return len(data)
        if n<len(data):return 0
        self.write(p,data);return len(data)

    def fromWindows(self,n,p,dc,pict):
        if dc:self.display.get(dc,'dc')
        ops,logical=decode(self.read(p,n),False)
        frame=frameFor(logical) if logical else None
        if pict:
            mode,w,h=words(self.read(pict,12),0,'3i')
            require(mode in (1,7,8),'unsupported picture mapping mode',50)
            if w>0 and h>0 and mode in (7,8):
                box=logical or envelope([drawBounds(op) for op in ops])
                dx,dy=(box[2]-box[0],box[3]-box[1])
                if dx>0 and dy>0:
                    ops=scaled(ops,box,(0,0,max(1,round(w*96/2540)),max(1,round(h*96/2540))))
                frame=(0,0,w,h)
        return self.createHandle(encode(ops,True,frame),True)

    def enumerate(self,dc,h,callback,param,rect):
        if dc:self.display.get(dc,'dc')
        require(callback and (rect or not dc),'invalid enumeration arguments',87)
        if rect:self.read(rect,16)
        raw=self.value(h,True); recs=parse(raw,True)
        width=self.em.arch//8; slots=words(raw,56,'H')[0]
        from .emuSubsystems import WindowsText
        heap=WindowsText(self.em).nativeStringHeap(self.uc)
        size=max(len(record) for _,record in recs)
        allocation=heap.createAllocation(self.uc,slots*width+size)
        try:
            table=allocation.address
            self.write(table,h.to_bytes(width,'little')+bytes((slots-1)*width))
            ptr=table+slots*width
            for kind,record in recs:
                self.write(ptr,record)
                result=yield windowMessages.windowCallback(callback,(dc,table,ptr,slots,param),'ENHMFENUMPROC')
                if not result:return 0
        finally:heap.free(self.uc,allocation.address)
        return 1

    def play(self,dc,h,rect,enhanced):
        d=self.display;target=d.get(dc,'dc')
        raw=self.value(h,enhanced)
        ops,logical=decode(raw,enhanced)
        if enhanced:
            dest=words(self.read(rect,16),0,'4i')
            frame=words(raw,24,'4i');px,py,mx,my=words(raw,72,'4i')
            require(min(px,py,mx,my)>0,'invalid EMF reference device')
            logical=tuple(round(v*pix/(mm*100)) for v,pix,mm in zip(frame,(px,py,px,py),(mx,my,mx,my)))
            if ops:ops=scaled(ops,logical,dest)
        if 'recording' in target:
            self.append(target,ops);return 1
        temporary=[]
        selected=target['selected'].copy()
        try:
            for op in ops:
                if op[0]=='line':
                    _,a,b,style,width,color=op
                    pen=d.pen(style,width,color);temporary.append(pen);d.select(dc,pen)
                    d.drawLine(self.uc,dc,[a,b])
                elif op[0]=='fill':
                    brush=d.create('brush',{'style':0,'color':op[2],'hatch':0});temporary.append(brush)
                    d.regionPaint(self.uc,dc,op[1],brush)
                else:
                    _,point,text,font,fg,bg,mode,adv=op
                    obj=d.create('font',{'fields':font[:28],'face':font[28:92].decode('utf-16-le','replace').split('\0')[0]})
                    temporary.append(obj);d.select(dc,obj)
                    self.paintText(dc,point,text,font,fg,bg,mode,adv)
                target['selected'].update(selected)
                for handle in temporary:d.delete(handle)
                temporary.clear()
        finally:
            target['selected'].update(selected)
            for handle in temporary:d.delete(handle)
        return 1

    def paintText(self,dc,point,text,font,fg,bg,mode,adv):
        d=self.display
        height=max(1,abs(words(font,0,'i')[0]) or 16)
        require(height<=2048 and all(0<=w<=4096 for w in adv) and height*sum(adv)<=0x800000,'text exceeds rendering limits',50)
        surface=d.surface(self.uc,dc);raw=d.pixelData(self.uc,surface)
        x,y=point
        unit=0
        for char in text:
            units=len(char.encode('utf-16-le','surrogatepass'))//2
            width=sum(adv[unit:unit+units]);unit+=units
            if width:
                mask=d.stateTextMask(dc,char,width,height,1)
                for row in range(height):
                    for col in range(width):
                        alpha=255-mask[row*width+col]
                        u,v=d.devicePoint(dc,x+col,y+row)
                        if (alpha or mode==2) and d.visiblePoint(dc,u,v,surface):
                            base=bg if mode==2 else d.pixel(surface,raw,u,v)
                            color=sum(((((fg>>n)&255)*alpha+((base>>n)&255)*(255-alpha)+127)//255)<<n for n in (0,8,16))
                            d.pixel(surface,raw,u,v,color)
            x+=width
        d.commitPixels(self.uc,surface,raw)
        self.accumulate(dc,(point[0],y,x,y+height))

    @staticmethod
    def append(target,ops):
        recording=target['recording']
        require(len(recording['ops'])+len(ops)<131072,'recording operation limit',8)
        size=recording.get('estimate',0)+sum(160+len(op[1])*16 if op[0]=='fill' else 600+8*len(op[-1]) if op[0]=='text' else 112 for op in ops)
        require(size<=LIMIT,'metafile size limit',8)
        recording['estimate']=size
        recording['ops'].extend(ops)

    def accumulate(self,dc,box):
        target=self.display.get(dc,'dc')
        if target.get('boundsEnabled') and box[0]<box[2] and box[1]<box[3]:
            box=self.mapped(dc,box)
            self.deviceBounds(target,box)

    @staticmethod
    def deviceBounds(target,box):
        if box[0]<box[2] and box[1]<box[3]:
            old=target.get('drawBounds')
            target['drawBounds']=envelope([old,box]) if old else box

    def mapped(self,dc,box,inverse=False):
        fn=self.display.logicalPoint if inverse else self.display.devicePoint
        pts=[fn(dc,x,y) for x in (box[0],box[2]) for y in (box[1],box[3])]
        return min(x for x,y in pts),min(y for x,y in pts),max(x for x,y in pts),max(y for x,y in pts)

    def bounds(self,dc,p,flags,setting):
        t=self.display.get(dc,'dc')
        box=t.get('drawBounds'); previous=3 if box else 1
        if setting:
            require(not flags&~15 and flags&12!=12,'invalid bounds flags',87)
            incoming=self.mapped(dc,words(self.read(p,16),0,'4i')) if p and flags&2 else None
            previous|=4 if t.get('boundsEnabled') else 8
            if flags&1:t.pop('drawBounds',None)
            if incoming and incoming[0]<incoming[2] and incoming[1]<incoming[3]:
                t['drawBounds']=envelope([incoming,t['drawBounds']]) if t.get('drawBounds') else incoming
            if flags&12:t['boundsEnabled']=bool(flags&4)
        else:
            require(not flags&~1,'invalid bounds flags',87)
            self.write(p,pack('<4i',*(self.mapped(dc,box,True) if box else (0,0,0,0))))
            if flags&1:t.pop('drawBounds',None)
        return previous

    def field(self,dc,name,value=None):
        t=self.display.get(dc,'dc'); old=t.get(name,0)
        if value is not None:
            if name=='layout':require(not value&~9,'unsupported layout flags',50)
            else:require(not value&~0x11f,'invalid text alignment',87)
            t[name]=value
        return old

    def fonts(self,dc,p,callback,param,extended,flags=0):
        return self.display.enumFonts(self.uc,dc,p,callback,param,True,extended,flags)

    def colorSpace(self,dc=0,h=None):
        d=self.display;t=d.get(dc,'dc')
        if h is not None:d.get(h,'colorspace')
        default=getattr(d,'defaultColorSpace',0)
        if not default:
            default=d.defaultColorSpace=d.create('colorspace',{'profile':0x73524742},stock=True)
        old=t['selected'].get('colorspace',default)
        if h is not None:t['selected']['colorspace']=h
        return old

    def newColor(self,p):
        raw=self.read(p,588)
        sig,ver,size,kind,intent=words(raw,0,'5I')
        require((sig,ver,size)==(0x50534f43,0x400,588) and intent in (1,2,4,8) and kind in (0,0x73524742,0x57696e20),'unsupported logical color space',87)
        return self.display.create('colorspace',{'profile':kind,'definition':raw})

    def nearest(self,pal,color):
        entries=self.display.get(pal,'palette')['colors']
        require(entries,'empty palette',87)
        return min(range(len(entries)//4),key=lambda i:sum((entries[4*i+j]-(color>>(j*8)&255))**2 for j in range(3)))

    @staticmethod
    def formats():
        def fmt(flags,color,depth,stencil):
            return pack('<HHI26B',40,1,flags,0,color,8,16,8,8,8,0,8 if color==32 else 0,24 if color==32 else 0,0,0,0,0,0,depth,stencil,0,0,0,0,0,0,0,0,0).ljust(40,bytes(1))
        return (fmt(0x25,32,24,8),fmt(0x24,24,16,0),fmt(0x78,32,24,8))

    def pixelFormat(self,action,dc,index=0,size=0,ptr=0):
        d=self.display;t=d.get(dc,'dc');catalog=self.formats()
        if action=='describe':
            if ptr:
                require(0<index<=len(catalog),'invalid pixel format index',2000)
                self.write(ptr,catalog[index-1][:size])
            return len(catalog)
        if action=='choose':
            req=self.read(ptr,40)
            require(words(req,0,'HH')==(40,1) and req[8]==0,'invalid pixel-format descriptor',87)
            flags=words(req,4,'I')[0]
            def rank(pair):
                i,p=pair;caps=words(p,4,'I')[0]
                mandatory=flags&0x3c
                if mandatory&~caps:return (1,)
                status=sum(bool((flags^caps)&bit) for bit,dontcare in ((1,0x40000000),(2,0x80000000)) if not flags&dontcare)
                return (0,status,sum(max(0,req[k]-p[k]) for k in (9,23,24)),sum(abs(req[k]-p[k]) for k in (9,23,24)),i)
            best=min(enumerate(catalog,1),key=rank)
            return best[0] if rank(best)[0]==0 else 0
        holder=windowMessages.requireWindow(windowMessages.getWindowDesktop(self.uc,self.em),t['window']) if t.get('window') else t
        if action=='get':return holder.get('pixelFormat',0)
        require(0<index<=len(catalog) and not holder.get('pixelFormat'),'invalid or already assigned pixel format',2000)
        if ptr:self.read(ptr,40)
        holder['pixelFormat']=index;return 1

def scaled(ops,source,dest):
    w,h=source[2]-source[0],source[3]-source[1]
    require(w and h,'empty metafile frame',87)
    sx,sy=(dest[2]-dest[0])/w,(dest[3]-dest[1])/h
    def point(p):return round((p[0]-source[0])*sx)+dest[0],round((p[1]-source[1])*sy)+dest[1]
    out=[]
    for op in ops:
        if op[0]=='line':out.append(('line',point(op[1]),point(op[2]),op[3],max(1,round(abs(op[4]*sx))) if op[4] else 0,op[5]))
        elif op[0]=='fill':
            boxes=[]
            for box in op[1]:
                x,y=point(box[:2]);u,v=point(box[2:]);boxes.append((min(x,u),min(y,v),max(x,u),max(y,v)))
            out.append(('fill',boxes,op[2]))
        else:
            _,p,text,font,fg,bg,mode,adv=op
            ht,wd=words(font,0,'ii')
            f=pack('<ii',round(ht*abs(sy)),round(wd*abs(sx)))+font[8:]
            out.append(('text',point(p),text,f,fg,bg,mode,[round(a*sx) for a in adv]))
    return out
