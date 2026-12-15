#include "gui_runtime.hpp"

#ifdef _WIN32
#include <algorithm>
#include <GL/gl.h>
#include <bit>

namespace wr::gui_runtime {

namespace {
float real32(U32 n) { return std::bit_cast<float>(n); }
}

void Gui::install_opengl() {
    auto gdi=[&](const char* name,unsigned count,std::function<U32(Args)> f){api("gdi32.dll",name,count,std::move(f));};
    auto gl=[&](const char* name,unsigned count,std::function<U32(Args)> f){api("opengl32.dll",name,count,[this,f=std::move(f)](Args a){ensure_gl();return f(a);});};
    auto wgl=[&](const char* name,unsigned count,std::function<U32(Args)> f){api("opengl32.dll",name,count,std::move(f));};
    auto pfd=[this](U32 at){PIXELFORMATDESCRIPTOR descriptor{};static_assert(sizeof(descriptor)==40);auto b=read_bytes(p,at,40);std::copy(b.begin(),b.end(),reinterpret_cast<std::uint8_t*>(&descriptor));return descriptor;};
    gdi("ChoosePixelFormat",2,[this,pfd](Args a){auto descriptor=pfd(a[1]);const auto result=ChoosePixelFormat(dc(a[0]),&descriptor);if(!result)p.set_error(GetLastError());return U32(result);});
    gdi("SetPixelFormat",3,[this,pfd](Args a){auto descriptor=pfd(a[2]);return native_bool(SetPixelFormat(dc(a[0]),signed32(a[1]),&descriptor));});
    gdi("GetPixelFormat",1,[this](Args a){const auto result=GetPixelFormat(dc(a[0]));if(!result)p.set_error(GetLastError());return U32(result);});
    gdi("DescribePixelFormat",4,[this](Args a){if(a[3] && a[2]!=40)unsupported("DescribePixelFormat requires the 40-byte guest descriptor");if(a[3])p.memory.check(a[3],40,Memory::Write);PIXELFORMATDESCRIPTOR d{};const auto result=DescribePixelFormat(dc(a[0]),signed32(a[1]),a[3]?40:0,a[3]?&d:nullptr);if(result && a[3])p.memory.copy_in(a[3],std::span(reinterpret_cast<const std::uint8_t*>(&d),40));if(!result)p.set_error(GetLastError());return U32(result);});
    gdi("SwapBuffers",1,[this](Args a){ensure_gl();const auto value=SwapBuffers(dc(a[0]));if(value)++swaps;return native_bool(value);});
    wgl("wglCreateContext",1,[this](Args a){auto h=get<HDC>(a[0],Kind::dc);auto context=wglCreateContext(h);if(!context){p.set_error(GetLastError());return 0u;}++contexts;return token(Kind::gl,reinterpret_cast<std::uintptr_t>(context),a[0]);});
    wgl("wglMakeCurrent",2,[this](Args a){auto context=get<HGLRC>(a[1],Kind::gl,true);auto h=context?get<HDC>(a[0],Kind::dc):nullptr;const auto value=wglMakeCurrent(h,context);if(value){current_gl=a[1];current_dc=a[1]?a[0]:0;}else{current_gl=current_dc=0;p.set_error(GetLastError());}return U32(value);});
    wgl("wglDeleteContext",1,[this](Args a){auto context=get<HGLRC>(a[0],Kind::gl);auto value=wglDeleteContext(context);if(value){if(current_gl==a[0])current_gl=current_dc=0;handles.erase(a[0]);for(auto it=strings.begin();it!=strings.end();)if(it->first.first==a[0]){p.memory.release(it->second);it=strings.erase(it);}else ++it;}return native_bool(value);});
    wgl("wglGetCurrentContext",0,[this](Args){return current_gl;});
    wgl("wglGetCurrentDC",0,[this](Args){return current_dc;});
    wgl("wglGetProcAddress",1,[this](Args a){
        ensure_gl();auto name=p.read_string(a[0],256);
        const auto address=reinterpret_cast<std::uintptr_t>(wglGetProcAddress(name.c_str()));
        const bool available=address>3 && address!=~std::uintptr_t(0);
        const auto host_error=available?0u:GetLastError();
        const auto target=p.lookup_export(Process::ExportLookup::wgl,"opengl32.dll",name,available);
        if(!available){p.set_error(host_error);return 0u;}
        if(!target)unsupported("driver exposes an unmodelled WGL export: "+name);
        return target; // Never expose the driver's native function pointer.
    });
    gl("glClearColor",4,[](Args a){glClearColor(real32(a[0]),real32(a[1]),real32(a[2]),real32(a[3]));return 0u;});
    gl("glClear",1,[](Args a){glClear(a[0]);return 0u;});
    gl("glViewport",4,[](Args a){glViewport(signed32(a[0]),signed32(a[1]),signed32(a[2]),signed32(a[3]));return 0u;});
    gl("glBegin",1,[](Args a){glBegin(a[0]);return 0u;});
    gl("glEnd",0,[](Args){glEnd();return 0u;});
    gl("glColor3f",3,[](Args a){glColor3f(real32(a[0]),real32(a[1]),real32(a[2]));return 0u;});
    gl("glColor4f",4,[](Args a){glColor4f(real32(a[0]),real32(a[1]),real32(a[2]),real32(a[3]));return 0u;});
    gl("glVertex2f",2,[](Args a){glVertex2f(real32(a[0]),real32(a[1]));return 0u;});
    gl("glVertex3f",3,[](Args a){glVertex3f(real32(a[0]),real32(a[1]),real32(a[2]));return 0u;});
    gl("glFlush",0,[](Args){glFlush();return 0u;});gl("glFinish",0,[](Args){glFinish();return 0u;});
    gl("glGetError",0,[](Args){return U32(glGetError());});
    gl("glEnable",1,[](Args a){glEnable(a[0]);return 0u;});gl("glDisable",1,[](Args a){glDisable(a[0]);return 0u;});
    gl("glMatrixMode",1,[](Args a){glMatrixMode(a[0]);return 0u;});gl("glLoadIdentity",0,[](Args){glLoadIdentity();return 0u;});
    gl("glPushMatrix",0,[](Args){glPushMatrix();return 0u;});gl("glPopMatrix",0,[](Args){glPopMatrix();return 0u;});
    gl("glTranslatef",3,[](Args a){glTranslatef(real32(a[0]),real32(a[1]),real32(a[2]));return 0u;});
    gl("glRotatef",4,[](Args a){glRotatef(real32(a[0]),real32(a[1]),real32(a[2]),real32(a[3]));return 0u;});
    gl("glScalef",3,[](Args a){glScalef(real32(a[0]),real32(a[1]),real32(a[2]));return 0u;});
    gl("glPixelStorei",2,[](Args a){glPixelStorei(a[0],signed32(a[1]));return 0u;});
    gl("glReadBuffer",1,[](Args a){glReadBuffer(a[0]);return 0u;});gl("glDrawBuffer",1,[](Args a){glDrawBuffer(a[0]);return 0u;});
    gl("glGetString",1,[this](Args a){if(auto it=strings.find({current_gl,a[0]});it!=strings.end())return it->second;auto text=glGetString(a[0]);if(!text)return 0u;std::size_t n=0;while(n<32768 && text[n])++n;if(n==32768)unsupported("driver string exceeds guest limit");auto address=p.put_string(std::string(reinterpret_cast<const char*>(text),n));p.memory.protect(address,(n+1+4095)&~std::size_t(4095),Memory::Read);strings.emplace(std::pair{current_gl,a[0]},address);return address;});
    gl("glGetIntegerv",2,[this](Args a){unsigned count=1;switch(a[0]){case GL_VIEWPORT:case GL_SCISSOR_BOX:count=4;break;case GL_MAX_VIEWPORT_DIMS:count=2;break;case GL_MAX_TEXTURE_SIZE:case GL_MAX_LIGHTS:case GL_MAX_CLIP_PLANES:case GL_PACK_ALIGNMENT:case GL_UNPACK_ALIGNMENT:case GL_RED_BITS:case GL_GREEN_BITS:case GL_BLUE_BITS:case GL_ALPHA_BITS:case GL_DEPTH_BITS:case GL_STENCIL_BITS:case GL_DOUBLEBUFFER:case GL_MATRIX_MODE:case GL_READ_BUFFER:case GL_DRAW_BUFFER:break;default:unsupported("unmodelled glGetIntegerv result shape");}p.memory.check(a[1],count*4,Memory::Read|Memory::Write);std::array<GLint,4> result{};for(unsigned i=0;i<count;++i)result[i]=signed32(p.memory.load(a[1]+4*i,32));glGetIntegerv(a[0],result.data());for(unsigned i=0;i<count;++i)p.memory.store(a[1]+4*i,U32(result[i]),32);return 0u;});
    gl("glReadPixels",7,[this](Args a){
        if(a[4]!=GL_RGBA || a[5]!=GL_UNSIGNED_BYTE)unsupported("bootstrap glReadPixels supports RGBA/UNSIGNED_BYTE only");
        GLint row=0,skip_rows=0,skip_pixels=0,alignment=4;glGetIntegerv(GL_PACK_ALIGNMENT,&alignment);glGetIntegerv(GL_PACK_ROW_LENGTH,&row);glGetIntegerv(GL_PACK_SKIP_ROWS,&skip_rows);glGetIntegerv(GL_PACK_SKIP_PIXELS,&skip_pixels);
        if(row || skip_rows || skip_pixels)unsupported("non-default pixel pack layout is not implemented");
        if(signed32(a[2])<0 || signed32(a[3])<0){glReadPixels(signed32(a[0]),signed32(a[1]),signed32(a[2]),signed32(a[3]),a[4],a[5],nullptr);return 0u;}
        if(alignment!=1 && alignment!=2 && alignment!=4 && alignment!=8)unsupported("invalid driver pixel pack alignment");
        const auto row_bytes=std::uint64_t(a[2])*4;
        const auto stride=(row_bytes+unsigned(alignment)-1)&~std::uint64_t(unsigned(alignment)-1);
        const auto bytes=a[2] && a[3]?stride*(a[3]-1)+row_bytes:0;
        if(bytes>16u*1024*1024)unsupported("pixel readback exceeds bounded staging buffer");
        p.memory.check(a[6],std::size_t(bytes),Memory::Read|Memory::Write);auto buffer=read_bytes(p,a[6],std::size_t(bytes));
        glReadPixels(signed32(a[0]),signed32(a[1]),signed32(a[2]),signed32(a[3]),a[4],a[5],buffer.data());p.memory.copy_in(a[6],buffer);return 0u;
    });
}

} // namespace wr::gui_runtime
#endif
