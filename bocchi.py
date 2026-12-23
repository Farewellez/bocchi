"""Bocchi, a dependency-free colored ASCII signature & live progress bar for CTF solvers.

Example:
    from bocchi import *

    for i in progress(range(100), desc="decoding"):
        ...
    solved("crypto{example}", character="yoimiya")
"""
from __future__ import annotations

import base64 as _base64
import functools as _functools
import os as _os
import re as _re
import sys as _sys
import time as _time
import zlib as _zlib
from collections.abc import Iterable as _Iterable
from collections.abc import Iterator as _Iterator
from collections.abc import Sequence as _Sequence
from collections.abc import Sized as _Sized
from typing import Generic as _Generic
from typing import TypeVar as _TypeVar

__all__ = [
    "banner", "solved", "render", "progress", "long_to_bytes", 
    "bytes_to_long", "xor", "gcd", "egcd", "batch_gcd", "jacobi", 
    "legendre", "tonelli_shanks", "sqrt_mod", "crt", "crt_pair",
    "check_sbox", "invert_sbox", "gf256_univariate_poly"]
__version__ = "0.3.2"

_T = _TypeVar("_T")

_SIZE = 96
_STRIDE = _SIZE * 4
_RAMP = ".:-=+*#%@"
_RAMP_MAX = len(_RAMP) - 1
_RESET = "\x1b[0m"
_HIDE_CURSOR = "\x1b[?25l"
_SHOW_CURSOR = "\x1b[?25h"
_ANSI_RE = _re.compile(r"\x1b\[[0-9;]*m")
_DEFAULT_MESSAGE = ("pwned!", "yeyy!")
# Precompute lifted RGB values (floor 45) so dark outlines survive dark terminal themes.
_RGB_LUT = tuple(round(45 + c * (210 / 255)) for c in range(256))

_ART = {
    'yoimiya': (
        'c-'
        'rio2UwJ8w&(4f%pxj5P()FJC<+J|G23FqoI#A311g9F$$}t3vLs0&!JKo>Ig2?bR8XL*etQbL@64T@y*qPv_U`oEspon7LmCR|f6'
        'n=b_j`+K)&BMPgFe3g7X<%rA9#9x4b{H-7ZU%~565rJTUoaHw>seYuUYsn?0Na`R}-w-'
        'p4vURPsG>XeEnMua=!T&I{!7i|Mk~jRjX0c;Ly57W8g`_?$?h_>VB!gzHk4^*MFs+m(HC#f2&@e^8Jq0s(s_=D4(lV?c06wIrYkM'
        'to99_RhshEZ|h%=|3G&&bZicH(=}8)Dp(Gm_dk4gEUCxuT(nPcB`4>bZ@>NDjKtS}9p-'
        'Q3)9Tt(`?9|NS3Uk`{PpzO9M){qo*_NDmA^c<8pVsvsw0~t-M@7FpTpHa)2_9h?Zn=_o%*-'
        '8inMKMzN1rXt8J|tHA^wB_EkVqN1d6+`sfbd*STi9OJfaNHg0TJr|M^X^{1y%mkF5{PnnZy)ja>dt%us{xVTt+=P4SXt<&~!6TJ@'
        '9(=b*<475-xF0WDDJCn+cdiAzte*d#a-'
        'tr{{MVmKYwrg!$qFK)ndn<cJcI(0rLqi<u)MkzA1PVgt@;Gfa@AGE!EXjpiGi_9fy_>%A>uPefRgL-'
        'y)vDE+AeA=yZ4Uklul;}GcBJ=mWc~T)boARD)@@>mo_;$;TO9*ZhqUF<g#L<~`i*($=z!wsML@y6Q6mV{X{s{TGpY<8W?OkCV65U'
        '~$XLaPZObcpvc8gM*_AxXQc#?xdY(F)r%973-LjmW2}{TdoQ`h?L&e$-dN*^sHOm@i)NHzzVPEsF{%yV-'
        '|J!T6r{|x%Wsc|Ex&^^YhAx>fa+8LpNok`7rm9Aot<lqIOJ)lr_Wtw(ubhS{Dqmcwgb#`bzTV2$?MzgUJce<7vmZAC9l7q=lQ-'
        '+8P;oMpimPi;-bg}uUDi$YN>P>U4OBfXT%zQ`x=NH+6&3f7Q+X;4)umW=yE|duvJE<B-S--FoKU6tovS$Mzvn~kNz~URLx$T&&!3'
        'hYx4`*Xvg=rU#*U!3g(VX$jTvKQg1K%h{4^Sp{_QtBpD{)H{xfAIcRA?zE7vD=rQ~oh57TGxJlTc2EBf<h!+cc5DX4C)`_sCW47b'
        '-&c|Di%y9ao_eH9-'
        'c97a+8NX3V<O2wTF1y6TZ?pQopIoPZXt(schXk^r_t@`(~u(0^<zZ>>yo>yPTb?rNMZodH}I}c%#&m`i8SSkt@3{&jdl);wVWOi*'
        '%W0YxYhKuFN)7IqW(kVRNyM;ru$8*bfETy|w^1f&}ueW;e>3}aUlBe)~hbM~LNvLl8347J8MEP8b==eFPctvH&RbFrL=Itg=J{$?'
        '7>`WwzJBcVC?BLy<Bb5<@2hv`%**hbPUj6=T4*pwc!ah&Ws+nH*tLfZ4@0n}}T3C5(#jwiHrvg<xNWyQ?42JYu!Lqq47-'
        'rF*SwGjqvt})xxsB)Igq~#8sLs>Ssl3Qvz>AzkeA?neNs$Ln*U#qDW_R8fxKVyF67Hrz74}I~-'
        'cF<P)d^IepHNY9j*1tDgqu?MbSi|`GB5A8dQy2YM&=_P-'
        't46O!EQzDpkCNDHl<~|KC}P3X!1VKFMR4`V>vgdyEz9|^iy1p8mIcW&!4i3Yw?;f3KN5Y9LW>Dc)yuTE`!)suMW@Wj-YT<Px2dSa'
        'NlPfFY^{~F?cvHvKLae*^B#0)49KH1|LOR-)~w**^xl${Y1EvA~?rU@i-'
        'r4`7@O7FHs>gp*$ah>PmvFSh$(Y=VPmQyLmYkQUm3Uc$D|j`Fv}uD%hd3(zb~Otu1~Hv8ZP8o#Pju@YNq#YyF)Z=FaM5$}V?D#le'
        '-sRHs6QQnJU32fIV~`73>9Px6B6QG!VT7shnqS&Jr=Od3Fjb|Vgs>kbEld6GJl*Ex&%w8M*c8y0bS)hO{bo>DRo-fi*VZP5}w?hZ'
        'g9*eY)(2=}C+e7={rheG&tBt)KHjlJmel{geqch$96%1#FJrf?Y_3YJl_$&J#pkv!S4TIDg~*K%WBbJ|<<b^D`gGC5zoT<NLcnNR'
        'n7aWQFDrSkA{71yFbw32)4C_cEFTGb61?=YQ;gE9|$S8!=ge~P=B^S+%4ugCS`qTeW<rn-u+pUKA^K782X&fC02Tniml)%PFN_-'
        '|Uu=L7zHKE8%e$3mr_WtL>AuEh!8gz;K9zw+!FQ2V3Hg8k)K@jo#jHTZO9HTMHYvVXWSj}j+SaW00Jx3?>24eqOGq1)!=fbpKS|A'
        '>1Szw^$HQ0M4(*^^c5SyWM4uz=FM`IHD>D<$JT*&9ZShGzWQ*@@yjAL(;%Ugf%TWK4gau5jkwlEK_rJ(dTtF5He9FZg@$eycmL1^'
        '=t7MhpJ#lx~vV7yK)Zg~62!6r!!44h2yuy{-'
        '_9)jIsH&|PLANc@oSlk~splDY;`i%Zd>*)j+F{kY`Xg~EZ&xEL`WWpOUAuWhIt+N&=HdhM6}5oaLhxBg!<YebI|!BcqX(M9<#xGS'
        '%Nx>1%qnzFn(e9WK2necgZYc+yp6Q=WcXAsMsC)2fA3p`usaCOCC$`5#RcdavbBPa23rxzu{HLvp)b0u^%C51}`Tj8Cf(({)@Z%+'
        '!|=fbEsEIf3`zpB3#mm;Os5xf$PdAG-'
        'p$}{0qUX$8f7VIypXFz7;@Je2+TZrP;7EXxP9QPWEJh>`<OjlLc28J(8P5ag14>kj0+N*xobLWz47kG?&m11wmRqx)av&*`2dzl@'
        '@%e(S2W;kVO<2fBXodKQ4W8G#vom)>OYlSBs=0@C)o6hC*1w5APLs=iTd+~9zCvQXtu7-'
        '`Fd|wFfw)^q<NR)Wd5K4Bgpz?SKstXak6rOsy*{6!<R99mu6<*rZ*MR4dPJBMUTDVBCzbu+_G=Rs2UVMIak>|G#b9F;3du9!w<a~'
        't0wOB>MaC<s5X%+T+ZvP|dZ}y4_yJq$6!h(U0is8ns$r{(5;xGq3WC`zYna6YC6ZZ+TY1*(Ky45Yw`o0;a-+ql-tHw-kP>Tc0hEl'
        'rKi#NhICE^=PHZJ34_+*L;SE9UK#OK2iyxS~VAoy1Z{z}31R`z_druE>VcpQ~@oO1C$=Y5B9!By%W>rClkKk-'
        '3vJdT|}$<=L~N($gW<WgyyCp<lt$C<Fne7d|wRdy~`IosBzG%6%XosYlrtoFybH}ty(tXn$HYw6%_<jfgWnKyqJx077pko4SEH`u'
        '$F(~0wFtUH=fod)6W>V%JvFYf*!L``-jwowhDM%%#tAYK<N7N6rG7)MdOei?-'
        'e28!3o7ygJA?0rQWJfs$Z!b72w1J;q{+?4`nTk$@Le7X?L?bvA?o7|BLQ*3w<JDyKxS5cBSgSTfka4JRW!8`7r+ewP|0^Ds{aXEa'
        'f+ACD<UN(g;x-Hgx{q@&>s2TA5O|yI_4;vCXsxxmR9TlH4C-W|85|36p@-'
        '%uBPjcrncl0F2^>iV8tnmD~v%D?H<5i}3n8GNIn&=YW(U6DhT=^`1sq~2W_d7*A*}j@>3;R=kI81aQfYMz-eAwnurO~DP14LJo$a'
        'U?-HrF0-I+7C6<jup{$?Sx3eEvYrO}64g@-z-'
        'l@4~C|+XeeiJimJyr}pN!n71N((G<3fw%~crbk+Ndv8q)Q`<2Q|(N*)R=O5&(fajO{Pt~UOYiBaEudOO{v;%9W4kOH|Cnv*1PYYb'
        'RkTe$q&A!C>#c_Ol9x)CM6g8;BSz`kZwlm;@eS0<!?7&vH5yIu$L{GD%w>R-'
        '<YdD){b>{P4KRyU2mF`$U=}vE1KD?7UC{KoScI7B8&v!&6|L=p;Wb^n=C@$ntb|8V`fC)TZ-k;m~5tO~Wg-ZF7(*^0w@79_3Z!W;'
        'wlWZE^mOD#2@p1e7O75m|GI{x$FW&kOb8oatgDo0W`*~v5u21F-8jAPWF{;C{b9lAc9o4>-'
        'TopZB+|ioXPp@<S<StUJTM_i#4{XwD%!$@Ucx%)l)4q-Lca-#W0Ur*m5icLl+pRvlTt8p@zYia`dQ-MTT?6U;?cRLc=1KX%K(2ZX'
        '6P<BIbx7tzG-k(yPLv%_746+fX@M_WhcxH$xdLhF5|pLIls>(}yGNH$e!Rq|>l^uSJcV~hlGriYT=gt<f>L=e?PJ-UoW|-Iz|-'
        '^VKZ*vce_xj#-FLZ<9L=(U{S{Z^g-'
        'dn{SBqYr4<5^M%jWRm1e*%i5!%k0z#poU@rwpGd)rYoegG+5jD=$&P+ZIA?T$dnTg&;p&xd24!zpsHhhwW`20R3NnSpKMk+!U$T>'
        'AZz#~^OSEP&%-JdF|FJDiB(e6D1(&0JeMpNnf|QU2y4%Cg7su^1|!LitlF-(IBR(II$#ma>P(DeB#ndn<cZ@^~FjPeiS#nt^?u-'
        '~N#_U{cR++m{R($lMMlic_n`@p-rO=&lt!N}WgIa4X)QDdfi0VpjAS%!==SW~*isl7FmCmR&pc46tR-'
        'ypdF%juF4VloH8YpLct6E^ss(Cw1e+#wF7G()U~cgnxzLe_8M^j#<R3?4|6U+KtlV>EihdP@dgD#pxU>&uv8U<Or&=TTph7ijpf-'
        'JU@@}rOd$lo2WkAqwK|H_Aed4?RjRZXKNf(pD(U?4)^O+&A@LS`=58e|BF|Mo$fex!7vBLwl-'
        '134YgEpG)VQXXfdxhEaH5q6Utr7dA%o&l!$b^C(mQ0z8<mF>ycWg5rIEd$FJJA?4LPEJWwzn3f%-'
        '>4@!#M;czgUrgtOHxeFW#r9`}@8vhSlzx4kV!T&+r60Su_&34C$-'
        '!DLMHb*pMqd>S59_>MOtqA4QV<=voqw+=}<(G3&JUuRQd=FL0O__-&^5I^J-P%z+&$RM$t`qN1g)I7KpMl@Ke?j03t<3?m-'
        'VADMqHwV=R$N&#na{gC1Uo;Trq5-'
        'mnGR*@p53$*)#Ib6A2Ds);ZyA^{A$%Ep=)~*26SiRjQ%{$m?Jqrv{Z2ZxXF{x+kLsUb~*>#2JkL_nedr!)eL;t;)&wODz17C;YPT'
        't_@%ul&g4;kCR^|><l~-L@@5Rhb4U;FY>q~GcLx>M3q@Zx$^Xx%;?7Rd0QF4Vhl(eZ-'
        'P*(L#TGnVW~qGQ)?W22$N9Dx(;q$mdC%*8rT*Ol7dq64T{7YP>6rPXjO)VXwXVVozKRc9-'
        'AgyR_WhJOr9VsC=vD1wD)xI(6za>N1Lrvsy^ey`EjhAq44<y;<juJviUj{Fk>e%v`U(HIS7EH?A?3kf&iXmBYnmPJ^F6Bc_w#OF9'
        '>q`R%+lfFI}@oqUqI!VOb~289Z6xel@ash`O`e-@OY=p#my~MbHMdYRZDffh?0{Tls`KU%GZ?M-'
        'p#EgZF%6{j=S?r6&#u`UM$x6pLGU)+bgLSHhZ{!!m>%O$HOO2DvO=inS1fJ*Ak|-'
        ';MnR0D;>J*NO2v>xrnKXGVzZb@gvx23akAy#FIS5w`&(p1W(0xNME9Rb!MH30qeV&aX)b`<-'
        '3Jrgo8eA{<7X=FJ#9w8y+T1=hGfPl;ZU-_&RdjW4yHKZYoYn-'
        '(TFws{>g~Yul3f7A8E{l_XJjw|F7(KUeYv^TMjxs9G`y6=yO~JQE+PddtVVyScr{f(Ogm@zAZU^4Y3h%J=)+9_>nTt5=l=JpWkdB'
        '?Bi-s*$k7`E9QE6v}q`sXlF2^Y$`c9Ej!Rg&kbpeUf$F3GACQkp<PhW`dN|>&KtStlNl8TNCcBTS)2VrIh9`;BER;O0#G3HgyWe-'
        'FomWWsc~82k&<W^6_A@XtrQ~VFRTnvKeKh$JBNvlpGfibT*ChW9vkZbF1b;b*<pvEu<dG*B7P#U-'
        'A6nHq!bwW8c_TJX>bP&AH}^$~|*=dpLO0pUuEOD-'
        'V6EzW=D!;;rGXKdA2u#4nxdobEB5^rg;<H=BjWcPx`WUPS4IEqs3S1QbegqqgI!Wk8Z<JpyahVd8h+vq3|f?TxeuXs$zP)^t8*Oy'
        'PaH3-'
        '8jM__%&5?~+|OINO$ki@H*>GYIaA#@^T}{k@T=+aegGU7JT60zvXu>84OBj;Zev<f4>3pvGKz{m*M4T&13g&$lSPd6FL89GTjqA4'
        'ey);n6Zn9tPT1mWzf3^|4;`=RWU`;D-_xI`2z!pGub348_}R-'
        'hA4&6oq7gyIE1}&E3cTeHVyYl+0>PU6Sk7C7@O<CVc%JshV1x(KBRc6GPF4zLe+8;O)AJyi1+LhcwC4>2ggO!;^5~o}~l17Co2Cp'
        '|kn8KZdd+iNs7EOoiwH`{Ph-iJ;<C8j7nMP+t4@_$#mGi$~f(nbbv^f<vh>bm=h;``%8t_Uysli6#^;X|H;}WoG5ey*{c<zRtbA`'
        'ugjC+jIYC#y)<5lUcIcl+OtZoK=ZVJyj(|%P89_Uh+Tyw}ZzMKVb-'
        '=bC%$2zl7y_He}SUOSDE^rhQ+XxSI7@|5I%?)YTx^yeX%aIG`$=PD$EW-Xx5sBxx+~l15P~b$A>!n4J!d+0);EQ?q(=X~hH{hE3='
        'Eg25DrOh+Z$qd1?1LS{pa`@gNrg85yUnP+>&pYG-6>Ltu**_IxHeb2tmbm`-'
        'QbN9aN9p8!v9<7y}Sf)CawD_64w1&UsfqyzJ_<bM9$+~CV5SKB<Delurm^(>%z-=I(HZ7rirx&l*FXVE-'
        'C`vX+Uft`<j(`=Uy1Fr2-<0{)YZLrK4ffc#WAm6EoEBZUuy_Q~-'
        'OWfHVkKJpE1xnaeW^jRx&~wTkUE~SY$rbDx^QQyJ^M$tWToEs>>l5l8xgascwc!TM|xe2yKsFK=ZFV-zLz_Bf$Um1l5FpVIGeP=%'
        'EX=?f_slX&ax&|&B54?_Cyc2rexg!#pATe1Pt!9`_Jw>ef7_Sz312Jwb;d_)`9^8j)hJcN21$QMdCasUKROLvC{*^9&fINjOS+H7'
        '{T6~vZ6(>$4zqCN<2pnWJ0fgMD`fSw(0%2oUXoapU2gJi5y)xkj!CSS=+r8H+%-'
        '6$ady^@)%iT`M7Re6&ICdPoikDEvve;;N+Sma9cd)%_0=%vQS<W?vegisQF)d{=>d_u8--'
        '?#YICnAGUyg?Ym*n+y={bed*Op`oH&Nx(oij`%c8vVgN0Sy5jHH4MoPd$|vz7h#zDTq(0>P`@Z`>gZ}=$Up}E{m#vG34rb-'
        '};gt!CClkA1B2RKWs1Wa?-0R7mh)G-v8ih)-'
        '@TX0Sd0!wk*zH56>#xk4IE{^|JK5m1fa?h}xSzY6JJB<_?LUtFqr0$e?idos+OyoOA;qgkQo7!W3*HWRnrY+JUWd5utvR(?IPQwz'
        'en!3TumROo>G>;pg1xMpk`GR;=T+1^UPmvGT(?>{XcsO+9ck9w7IX7{bhDp8&pvAWorQ;7Xm9C&scCPzx3pvD$aa(_IaX%$Z-'
        'e7E-'
        'waZBe|YcSKd5KnH*fm?VjjNwJqP4^xnwLI<;c=8qbgU;aw5TV7FX7<pnSWJvSO#FLb1c6@^$)bRq3V$RBT(qr_GCbn>7d39xrw+8'
        'o-n`T}TYy%-QW{Nu27;vCx@(*dbYMYHzX!cj4o?jXd6+z{U6#gm-BrS<jxgJ0iK37QnUaU`qBSz=Lh#Gu6IQIObF?<wsH_6J$}gX'
        'RR#J<0Hw!gAr9;RP8-'
        'Ek;(og)97Pp&9C;3{5ohdmYv4ZvCBAY?MGwLZUAk~dtqzQo1v|Yi63mHJm%I*>0#dRO|NRz^#2l!s`rP8M^az;FQ|uFZ`JjWT|7M'
        'OaQrd~(o!o5Qr0Vr(y}Ty#YI&<DfEGTE8uV-hZhVZf4m(W^HP1<DtaL6O~wqAg8vckF^tkNW_$KgF6}(Ug*`V&bdTav$`Vdb>B-'
        'KigW!yMPd{0*)COKAE$2nSN=lQZ-'
        'w#Q~dUco&C$@4qKaneiG2Gmr&X#4<*wUvxilPucAB?B+U?R$+>je9al<iO8QBJUUsAa_I>Jh5dfYbhixo~(b{p|Z-*<%tmy(VI8-'
        'j|k5Y#83A0~0!RVNq*+_6%>OOzv+=(1@XT)-'
        '0G46*h0)1aEim7S+OU{_t0r`RmS||F7kSs!ZtO;__Y0;$eBaqTGlIi&4g`UPneq6zBXV@Mgm-'
        'D)+5?^e}yK;l#SX%sINW{~QjxS61v?rmWb$l(!kKa3PYjsY|i^>K8WU9K_Xr06wE8QjnOBm8m5mgX{_G+nJIx*>Hceczx;H%Q?bZ'
        ';Z^r)RQnUTnI6p2VeVMy+S8$JPdc>gkA+1ahBPx3Uo;#}XUX?%L3t{hI~l<g4e!SiiBul45?VFm{7g#@&NJfk;pxN=Z;hFu9actN'
        '=-'
        '*=ivnL8?E*mAj*Nu{_Wju_XPO)cq)!wN++3Yf$EzZNqpE#^?ZJ(}pdbH@2)zWJ4v>CHqI)r<=*8Fp@{%@RZQF}4<v3m9UhYqEzIG'
        'nI>x*~be!b=<7#%8`wn=plAtIaM)POtv^*MHs@;K4D`gB?pNmAjYoe!Dl9<7abrohKc?ufwbv9whmN6T8BPs|U}reDO*;nAtL_zC'
        'Njg`;Zgr#s=ScYz|&bq3;~F1TP}V$$^0_tT8s}OS_(qbnG#T?!89Pxz`XZIu2x*QF{u;IB;^=RCZ1tR)u?fi{>12bz+axNGf;6b2'
        'o7s4`RmfG^8V2X0#`Mp$lv0Idkub)cnOc6lHf&eJZY6C?E4wvc-'
        '#Zcjbrdkjj#rP{rG<P?SY+Y@IooVEYafO>`i5iqqpsBb>Gm>hHYN(b1{y?>DOc(f5{r-'
        'yeT@EuluVgMN#@HfZeY{B8aEt*Y;gS$vm+OZdEHiIV-^yga;`xWQH&i}zq`6LY%s9?9y-'
        ')7TLf&8aO%$qbGo+RYb_nwn%a)?<0yMtIiKVxVL-'
        '>o!(cwdz3Yj@>aEIG#5B$I^D>XpFl$VkSAZZI3~8>M}(5+>xQb)Msf`zyCm3hn{53oW<F^G)|-'
        '>av*j!<?8vkl*jAC36$K*1=VADSx-^EI8OP^{V3kwLZ#j-'
        '{UEDUYQXcV`}nGgcf5V_jFK0xRb}O6%JTci6&3r}Resu$rrI)dH1<7Ru<JVu>mD=ib?!OGRlxe@cfa@#uEU>Tmx0L1$@xa@&(w3F'
        '-kVU@sC{=A`xJli{rlXMpAW7?A?wv?>6r*04#zEKX4?*|8tFpJ*FQ1#=NfEH*-Xb;T12^dv1h6)I|cJ&+FD$1X-'
        'J`=4i3hq*!3TWb>CswIgX;+gt2s=EV?;r46XVO#k}W0ta}c@R#sPIJLVa;;n*TK_6LNpZG|s6a~82LCWajm;p`6&<fHVu;@NRjil'
        '=<Oca+jgoB4caH;NB;P^s~Me-mZdZOR^=r1b12KB@OnF74pnh6D}{_?4Gwt9V@)$^E6%c@#LGmkDmFqKS@*+))md1>=X{*`qsSTA'
        'H8f)6!=6pU$u4e4}3fh<iMLwnzBYUwVQnZ|dTaygp<pVmK<x&PDL~N)+2%`;z3bjNsm_nO(gGn;PnItd0if-'
        'Dk3SjyDI_7ZK{=gRg0O_G;^LrIkK!Y+G`_bu-5OQk%}5`eA3=51USX=+$os4ueK8ZMqXPrjB8n%S7f(9?u--aX9tpLB8uOinCIAb'
        '7~KzH&5~L<_WnT=3c=%js^sfyTXGV$!k%5ehu%hqI`7@%B0snKalHPsC+=h)6<mQ-h<-'
        '#St=i&M)C9v<*&|jYmEnmO*FXa=^{DZom-un^KeiH-dgEUGG~P3kzJ~HML~+ko5DDsy@p>~wchE_p=+mqcaCS@zHf8B-'
        '1GnHAD7Fh%EW2GX{{E{4=IcFn5N{6pX&3?Bvi#4$Qsd|(CJf1Y@<({Ms4OasLvwl@wJBfgf!G=uDK-+nwrdL+n-H?W^k^VE-'
        '$T(INhQ#3r*XQ5|c>6npjd}Q<*e+3Z2{cVL*?e4Cw91s3AjHGIczQ`}HE<c``R*qA7WBfy&PhDSdu}5BDzcvG@e<k8k4mYHv<wBo'
        'j4t4hMvj%3fTe^wC*L@1LUdo_d{>z8CCo9^u24{ZKA7LF%M>D)qTvH5czL?xN!DdGXC|JY645>E<x5cQ)kF!qJqS-'
        'T>#b)R|Dp#Z1M^gUP~wF@(C!%1;Ro8nEy3<?8>QulK1r<NtUravZ;$;YbW$x7*(@krcmq3N8krxRt`w%|WDwN02tbnN#h}d61IK{'
        'ZAjc|N0e+T_!Wsq7A-'
        '3)?jZV9m4DBvZD8Nf=ABhM4Og`H_>NfOe$N}Z(?(LA^B<fq{nBH5ShZTK@+gGb)ZN05!hLECwls1Zbn7&WdAnG)Mp<aUgGVuTYUW'
        'Rlt%}PxEt@oqqGpo86!zDsz<7^1{ubU*xlKH3j<8J*w2)cy;^X*XLC-BY0u$VUAd9Il7|QLczR57M&)zL-an$`mGD&M3#pxGb;V1'
        '8?hU1<^0_P7@|J@c4}+&sej-8gpyZL0dlXL(9id$2NPYjO{MD7>ZJRbloW6Y7?k_Qye}BzBzWsZ7D#tVDd-'
        'XLgeBH3DltR+u(iJyzSD-rSjq+9w+vbgB(=72mtxb3}!hyF3ck*J}R$jaoO_LvV>&;7M4C+skjuyx2X^?O2z^?fb6nE}`yRHs_KJ'
        'kS3Cg8gwnwan;HYDYeo03C%QWjobQ7oC|&yu0zIT9Mc{k$xSH|6s9z$V_F-pz|$8!0)E#fj-XIbvCtBGY<oH>$}2qq-bxtHC9^2D'
        '~29oa_DcIBl<u%Gng<I73Q(yHUA+4p(Pcaj-'
        '*uP7Q2L#femoC5EsmBTsPuOv%e<ynX(JOXqHIamOwW^|YXPTn`@kOy_aP6v_^#aAVsEo*me$Qe4`oP+Tlfa#eiwo6D%)UFGH3qh}'
        'u+zpzLk=qRh+-@g};^Lrjw>-^6lzH1-)`zEN;S9&Wy7R{pkTnIeOrzj<k-'
        'EG=(%}|dIt(x=FNQY+z4S3|{%F{Qm_$WX8=+)aeNG>?1ug`An`rL2TnAdHaFr!v|EbS)H$$lmsI=SHE5zUV5ZDb~_CnF(?!kldc&'
        '2?j)t1~YJ_oLoET#Jq2a*BA(pk<skZ%A=hZAwP9;Ek-'
        ')T^n(;mjQQsHsQ%213o*MQ9iLX2W=XWYf_)xb~;?_t3&DdR=geB1ad|~Xm>tMZYE!6$kl<3IUMUt>8s~FzH^<Y_wSLFP()VxULJ1'
        'AV8;*Dc;_*RyMwJM$?@gUk#kg>D?)jG1C{6VWo=Yep4(9Q_CSW}-qzjXc|TJ2?k#U$zI=IL_l{j#^Y{7`W##uD-'
        '??+cufO~Le{mK)=bNwo>^<zO{MPmk4Tw1u78K7)??~19$PmiUtbu2R9N!kfayx4dwlU_KV^^+qH0Dj~CcH5>5Pp~I5*J=3hVk@bK'
        '2f84<5#^pIgJ|fv~6=<b!<tPqZ11jN8mgygpT%889TzAc{5j%5|>F{Y91TYi&!<+gYXdpxe*`3?W9D`Wv6i|F@{S+I&s6!fa_LGx'
        'z?^JS1j~+*0(v&9a{3Nzaj5O8ljqMN~Mc2Op*ScWXi!#I$Y`B9A>oUkwasSJ2c}|@5YqH3_<1A5#?+XN*8qG{n<Tyc_^Twln1x&^'
        '5OnfuFV+59lf8pXH<uKF8wLqevtADn*{$n6oS9<!bW6RNLn7iolC{ax3`{Fp4oLtRg}7m^9Lk<yp_3nb&GSm)81!HcE0c*^#8Z>X'
        'L|Gt^-tU#5tv9sP#hutamtWI-sCMFEi<-'
        '}6RVwBIeHwqmNp#M*X8tZTOI^X;KlOcyc=gvsY3_KLdWwy)|GPKvFsY&nH6<w@UUA44m52{eq&uOj~K?SiDL!Jfy9iN$r86%1`Kg'
        'y<QNa;PV-}9=61s7c@R5s6pwSWxD+4Bo!nH;jp)NQD_yQzH{*5(Lk_pm;haSisY7EfOC7FT7;w6MW3F~-'
        '%F~_(d>m~gn441JWXjPtwK-^7ldX+^B=eVQq-uQ2mhMKJw9}M1FqN5UMydB8j;>z8^`mE`29<me4!v{t32!f-'
        '<$mO1o<@ao&37$#wjHGMLP6CzN#(hXs4f?h<sU?TOaad>J>&VsC+x{Sg72IpRdPVS;=-'
        'QGl`n2xQC8eP$n)db{H5=VUF=e8TjYw7S?h96r^aQIlU77}!iMsUq>Z1`!=e=%<_=W6I~uAu7Co0$j{V79lgj1wnLJF4=G-'
        'vpQKvq<$aUjcs1xs#XY(v#DsPYGQ8~F6TTS(e*Vo~BhxVLr)0%9ZraWwI%10X$%B@W)>C=q|V+P|rU=nRRJJYT2R7Ou($(Vkli5x'
        'wgn<)vL30%zOF@3nzL9p-8q-'
        'vdPt<5159d26banss>^Me0Tvqqe;*5_PXZLYV|<AJ>aXS*~Zub&ykaZ7oU;?2`EKb~g>SFHz<c^~i1;nU4MTnU@YwhoQRvoavRYb'
        'TD!rEx~M<ove%+&FVv{6Yd3Hmv8(h5Ovxb&}6#i%^~2DEJHiT-?Z+f?Yg1@rb9VAM)tbBd#C2%H50CcyaqN#piEx>)2VI?c1(W-'
        'rT4Bi~C()#V;8fa5mYCtcV2SR;RLdbu#f$X{-%PBi?las=FC{JQYaltWm7;UPEM1BIkFA-'
        'X7S&ZC`gz^)Tmo$|BDAPvn03Tq+9PD0X##w8iYUHD&Qn)!E!YaO%*GBJn=in!0RkB=|LH&ihUld=^f6*r`3^bxi1JJp$XVQ!s62!'
        '@^FTc~Y3k<w*`)ve4p&O;d_HH06l7F1uRka7+Gu*;<cFmIfR$*5pe2X56$fsH({W+a{b4t%>h!!n1-'
        '1@s69T&IGH^HCEkkzO@CUAGy0v{M;Ts-rmofJ4g9=_Y~WQbS1A-'
        'YjS(HVVB!nZX7vHK<^<OTt1DDJ5#v3@h}gMo<(taE2{I7`>qu5?ou%ij^5|V>H9o9d5`TWd%1J%4$9JJyuN;l7v~RfBYG(}L#F;u'
        '{h#bP{>NQ`(|y-3b<Gd)4%-'
        ';w6&e@l6XhMSJk)Eu+sM)77n2=hCR;A?pFWFF|71nbibytxM{>x@l2ZeEalvycHxeQ#e^JbbGntg`4iNwB&BxGbY&36)-'
        '%m9t)Yhl4K_k*N8j?|8n><Zzax}C!+Oj1jT`f>_v*eylTc&7eGrGPmHa}Kpx^;UV`MGhuuN7C@HxX=`a!dMipNSraTQ}uW2LpB*X'
        '-RE_gDjhH+e(eS0mU6#aKc=NlrE+`+pK;MO`-Ja22|(7<EZZ|oXwG|th2c&PiKRAZ}3t+Toq2gTF9rz(%<4MKRpnS`SvC^@{-'
        '8vWkI21C$<dk$N|x%Q-'
        'Pt}%}zmebuS<Hr19ePHA?P$;>E>RJURD<D|?@E<M36EMhc(03}?r(X}rI8n0(*K{Acq((8|b|wV~+*t&CQLEe~a<)T8vwVLm>2$m'
        '?4-'
        'cz*jDZ|<Js)3fVBpAWelyqNhv{lq4nW)wASLQw;C4fI(jHOQ&2!^Q@>WY=%V(dNy#V{XC+!T)W?wv=>g%aL{_%&gyt9MdM8wrpO7'
        '?=9*5%k2y}(?)!yWmEPVYjd%kzF^*%8>0Ky)!5rL=YVkoQoEaRKR>MMevVQwN3D^fm#VYUuctCls@KW&f`1k&;c?Y@;qi01Aa&t_'
        'aLZ+xmCN$ImkOx3v0GxoX)2^9rFV{S)ZK-Hb0)BV{uGYQo<pLw1qT<-r_dvu$canYymS@Y-'
        'NV?k)Q!idH>0SKy!ZJQFQmqSLp%L7{J+Zi?eCqaeUN(3$J2A)w_nbsbpH1A>Dceo=Tj0ECe#S>i9R3X7fr~@80D^&fn)``b0jyJ*'
        'SD`wCf>R1<qOG?&p4Nm!mcID@v2>q_`2F8)z&7tt`6(!X_G4aldIX74VpUSYwF7!=#gDdhtthlal_PzS9Wcni!Eo{wPRX+4c6#sb'
        'D&LQF52h|_h^gfF_0YBn9~-z-07glRl)sqYdxuvA!p5W**VybCq?1nNyM8-'
        'Z!3TAed+be6X}AxtmA1YkEP1T8DC~X@JH(KWvTP7)I$8F>XLYzi@7MyN!`@7yHE%(&s6R26-'
        'O?kuuE&!JNCmxs3fSDElJZxa58E+M*<h{^vt%ZjIH``Th=v+(B5Rb4*5^@zj}W|ea%eCS-2@<3p-'
        '}asoZU3%+w!##(!8xE~Nz!HDwCPv!=0CuJJW>i21%Qt7_M0dCl6)`{frV|L{GNzW<&D)oYL{b;y?*<ZJ4Y*Pxlqgf3}ywaBfn#mN'
        '>%6f_k*ZDYi4b5r6B^vO5UWxGjZG7U7@CtmliaL;Y&d3E0(G}U8gOC9zI_R(76b$i<Id|NbJlh?2AW0`@fCH>5qTvR94!|@DR>A&'
        'Hh^9AdRQX{FE`W&8mUjF=JF639$MsY!EA)mXuC7jH;qq!dL%L!K})=wYBXYoQj*#{-'
        '(q&_cEeSYxejP}P{sLF~tl^?^n>ec=;_*b3d-q+dl+mO)2OQ#ks<EVk5GNWE2GNgaKjnw-&+IW9cgO%S@C+3G*#0j>pztq8_W-UB'
        'x)giD>eWL3$V3%nN&RLmChH4>r*ApHR{2Lk&E<BVj^N=gEu|bwwEe%2%>p-'
        'tA1Zp*8bz`ZQp)M)<4Ori_K6_22|Hc3BH)~8`b8QL)|KNso@o7+pWz~ORP3vYP^|K|lhb37(tjOtQO{#c-ive?mZ-iHlsyRsb=WJ'
        'HhnQOI1e7Q=!F3HDg+|~cC`uMl2ET#BP)%{)Uk6a=daS8>?=do^BFBymZRnJ#0wXHarNk#Di>G?1F-'
        'l`8bB~Lt}{P{^v29Eo?@&9dKuUfEAOqbw*wHz8WT)9n4M>wS++gmp0Y3^c@e4KHwU0Zm*IkT$QX0(<*Uc;SOQd@)7G6OkP+~1fF9'
        'XmkJj(qNJ%_ZTQHB!Sw(Sk_%y3{IN7G4sslr1$`A@i`$tR>fNS~I($7ST<0$dSAqtJi>44Qr9nOp8rM+H93vo!z_vz8bah)2xesB'
        'dLRAj^#CfBH)*w2>bCzR{#7XLEnGJT0PN!OJh>ox8%iU;iz-'
        's7Y?oC^U?LPGWc{X9fiz@LUf_xbOx2DGyiQ>oXS#FoXl2=k5U|6Grux?#)QhaMY9x<GY2bFkM>mM0ky^`Pv)Qy%}|xyMybB%P<BT'
        '+`6`E3&0_zuA^&OomwJY;-'
        '#y2J!_7@A*Ei52rH&R!EgSPZ*NLrb#xb)=Bi8Dg;Wv5~p6>oEoxOyqf~%TiavP{QUz_4~Z3TN9KG|FGNxbKdv19S=J`itReKNJ1R'
        'pFm4Utid;DJ$w|5~Hil2g~+cXlKD(t$IWlXpz@UpELt)q8ryCtw{rNn(GqUs1_@w_k9~`;G<cm>f<2!IJ$m)Vl*{~s$Y-'
        'D`nB28T$A%=O*t)G^~%YL3!^)dGNM0e!v~W&axfWV29juJ!L6ZIyl}GS$pkB&jJH-'
        'j8)v0_G2Vt}O9yb(eF}T$jmOKT1Aa{mN$q9F$Lvt$r~F8jO3i8Fuavj;qWp9hh4jAab20DVTxQMyJ0hI>@%QaPf4L`6kg#4WdTsj'
        '0{S#-gPg7r&Ej*pnKsbI(N6Jt8ip(UiYFcj=j-5zGd@hMGnFP4`;3V3c-%wBbU+|Z&-`G%xdsgOr5MEGqYs-'
        'n5vx!)nMN;ruR_U9NR<EIaogSG|hiDD)F&d57Bd@WzT^r7}Z;fkx;kG8a!Z`+H8_L&cYZ9he4<G6I<(f6|tn&;0S{ej4QlH7IM|A'
        'BvMAWWDMBSR~GHS%_PDb4A(vti3Mx5!~jEr#;*|X;?+qWO5pzr`2vUcHa*^5oahI|~~9_2Lg0<N-VS;9=qPp_gz-JLRa{_f1k^r('
        ';}OJ;cL8u!d@pqswVz<@A$eYcl6RVvSAQF(0(ig(w<|KCAXeh0;!{gj=|lbjU%cj3R!^Na3gM5WBzzvnc0W2aPRRIf{{c*q#(#j^'
        'eGRGjsJ$5Hr9w83NQe75E7plJPOV*H|TuGN6;+D*u6*qB_YLvADC7LCU2HV{AGrYX-Sk7s9UCRyqEOtI@uTwM*e>llzETofkWX`{'
        '?Rw#?1Oh7EadW5+eC_RNufj&7nuo}m_*!a-T0Kj97P%53Np+QFL1HGW}cjh|R3I-jJ~h!pL*?2xQ{ud7KF_9xrwvZr}{GAB-'
        'E%l>l|?mElCQ#aYR={T9```DFz2v38y+~{hgV4;mlF|XZ5mRNSh-'
        '>xZJU4Qs%IF0G&Fk<lcwI1(oZ7#ZBs3<+1uKe`yknsLPK3&;L(fB^(iv}InZ^_@QyW_`?|1l^a_NK3^yJ}feBV~}xaag_jgc~%ZW'
        'am7}Pp&|9#hY9=JKQF@5a6>Ge~&P{+(Ve$-j-'
        'FOznioT$Z4ow)!!+#G|8yjkgMjcC>O7J<=4K1FZLtUFNv66M>GA0UqnM|%M6G&l{v_gnc2`#m*Y)MxZS#~<lXkT2^U2g8?dpZ0m+'
        ')bkSd&Xb6p0<<KkJYQ5_$h`uNFg>@+ptu=vu$7KSo24cTZ|j}7C-lD>Ead$%0r`jv-'
        'VJ6+84yU$TP`9N}5EVC!N(7jfD^4m94vbYnKGuoa0OHSBV<<ULA&8b#(R;Y@f@BOUNXorbK#;uJBRav{@l4R|Vw-hl8r&XFaZ>Q+'
        'crjv4^xvlE&;GU}94+%_i4qFj{hkkR#YVnd$4K&$Mw-'
        'E)+n)2zehvY_o$@l)84eG<{xij(iPr%Q64T1h~_;`fkWY!L!Uuu(DTR2O!I9o8?tkaY`7N&d_9;%SMb$!qfB36VD;2qAi5l&2MXN'
        '|A;r+lefrs#II%uj~o;w<q=&xOC%7&OIF)0o7L-8iw-'
        'o%8E+DL#0V{X=?HW#c1ln{(WvIosMcVU5<0q}q2PCpe6BFJE>P?dRs*7o6UAiiP8*uxPXsa|VwlaK;RJw`xH{@$%z)bRt;v{>><J'
        'C5uF_T&4d#t9{M?;@o1@ecIplkCSK39q}mH_m<*hmV(OLWM?E{ZPfz{t6wp;>iM_!f7SiqaM$o3f&-'
        'K9_&Co~`F;Pra+|Ip1(Ide9x+d=F^Bruu*boYZF9zwy3(7#Wh)8vjUmuG3O}!CR{163wLFArCe}p%B)z9CJuTiSvw?P1_Pu4%M)c'
        'T{(r%W-&R<4=Z!8h3*5T{98mIPMSXD=Z4UL4qL=$qg^vGx=dLle~uvIIZbPVa-yc36#V>r2F9(($96^_?thq+{9$q3s_v<S8|B5k'
        'EV+l1dvp1RGY)AzV~<QiU6W-+p>J<Y4v!tlo*u&P&w&W-'
        'Ca$DuRP^Tv?oF+=o7az<~HN|xH7oM{<fwO{ieoO@88nfv`c$Gxjn`+?INj3~W2`1Q5Je#;kmY_e$I=cZ-59_4>e@2?6-'
        'b_#S0VnG9KMUG&W*Ff#p^{ZBa^k(umHSyDHiT@mb!7L7c?@0V*R{Xu>>J^2rWb)8e$;|HLK=@B}DbQ_FrNtZ6dQf%Mk{X!srb`Fr'
        '8MI*OJWm4E{3Z1Zk?#+ee#xlSuxigPOE@UIQDfmSJ<c?5$y4F3PWtxPnmbT9!+{9HT5L6L!cH@Nb_(`uL|;y1<@2og4Qb)=bdu-'
        'qZ)U--tt~LCt4YfmwXu?V_Go56FT-Zc>EDIIRddJ;n8he-bNpon5}N3$%0`Ix&b4`kt7XkUfA7}+&M*GuLw$zJ%Bq+C-'
        '*Og0y&@wct4FR*xgEUFOSSmtUzBPeqxR-`T20v4=nIZsKmWw9rmcyM$s%-RG^_o^#{|T(DlnE%$qJ!<(L{zOv1s6ELTlEQ?-'
        'MR>q$^sWL%wM7MyW$mJq<Fn>T|w*TV@(I$7|sVVnP!M_lsn$JYP!JUx}AFNRtegB^fQJii>nOX=2O}!yahr_G4>=2mAcSvc$X|X_'
        'ifhXrs@u_;uVmex4l(>2z&sNCzz~Y($T(H8rsn+-'
        '>A{vCz;E{PpQ9xo*kOZfse#kT|!=^e{BQqhBw4rRR$Kv{CCY<uk3uRN?bCoSm+k1*+cH{*8L?!13?+yRpCbep+;z!{)qQtn~^}F8'
        'tvq3WPWE1^*1`MKzc2)YIieTQlagX-'
        'i^24B6{8vOX!7^rQ`>CvRYVa&Fa1Pt0XwW+8Dy$B<A{gKWuM>O7WFPn&fbTH<*cam3gd)vukoC*Iqqb$g=y){vP|L`r-'
        'Pxq{!q0ggnQTahil!}^Bm8PH|5WaMd*5&G)bVrM>xoWNP!$XiZeuU2ed8OV_h+vwHGSY||@b{h4us8f$FjrHlIqeEvMU3xY(z)oA'
        '6u9B^L8#W}sX&_s}+?dp*HDm1BGN^4U`qZl@c~4s*MnY!5dguR+gZ_qdR$u?E_=owd9Ud34UKQpZrtmOnPrP`7T)|C!jTaA7+SLv'
        'mI#MVz-'
        '@COXiEGyr9+*hX>J(xlQdle3wc#m5hb6LRRRS?<G6)_p0(ZebPP37Ca}81i{|(}EGBvb0XKn(*0S`J_vY@3AuCB`o4$H#VKar5IO'
        'oA2$;8ndoiFI`em#fb&weYK1hjk5`(Z4|_OiUcuBKU2RjC3H}kI`MbVJiN=yI{U>NLN<P9LfNrrr0*rrlXFQ;IAjR>(fJDi_z_x6'
        'E%Bu)tb`11MZT;Y#TSkUb6w~nl@Lx9@s|3Eb9v9wbT7Stij*h|EpIeIL1b#u_iP@5$qd*U#qqx*Q!Oj@Q#`{&YBsa63yFc+Jb)VJ'
        'CK}^M|@N^fnGs)x-'
        'DnLGA~xRtsuxNlxX3g$W@6%uSsXI%)zqy4I~eU7OOLX<Xv^<%@$5MW@^mYHfC&ZZb*uKXCg;Vz;|gN0jo3c@C;>ATRRqfSBn726}'
        '~kkchzV>z|WFLw6*A^)fFrAfrKtx$bzwx=-'
        '8|ot?M;lkZ?)b@}X=Fp2+%HzcQk|5ymxZ(&C5j=^&YHyp<_q#h*Ia7&A?LfXAr*w5d@Yqo01lLSFAI$sUKynk(K9G^28wRpReH=l'
        '|B<_xLybg9QII>sjR=tq70IByofb>&2JnX{q;&)mc`XSDmc!sa>049eXn0%@2EfN5N}8vBArT_Fqa=fE!VPAw-'
        '9$@lTRDkZZ&`JjP7LPqT^WxjdKJUp7$ds~%Cc>Jla%cfEL=CzjUSvNR#s#2l~1{se@j5g3$=vsFiCeETy2;$>G>*Tk>720=9>=L('
        '<oZeUG=MguT5nnZi!L73NX%s}I&Eb7(@BY|wQ?<nT~+MZeVmL$y{j+bK(T34@*=ZJ3X%v!;PLus7a9mmcMtJoOn#@fl9@Ud$}p3K'
        'TE%T|gv1I$sn+HAzdqSoK41^-$6!-'
        'M073jc@>#wo(X(@7lWLT;@FRXH|G@Y<@|l$#wanEKtf*ht2;>d+S*{WgpnIUG0F$t;{ciMcN02=-'
        'b+N^AmaLgHnXqz0j>M1`f|HhMfEqHhJ_L-XW0(?yRXL}xSPxzl78GU_$vRYz-zZOn;Tv;se=onKG_9zn4z?a+ml-'
        '_*jthUBao8u&^LLVl`=O9Lac8u!D<a2##g&Y+csXsfmcMN0+{<J^_(B@P^0?ZVNpDO^ik#M!lTh??;$XVa%c*#>x9RP{GzQS5`_4'
        '4$P<A!oD=xdx4SXlKezYr{(BbV51H_UxxAR{CG|2>!7(_#OY$gsc%8GB&X;CS8$|RzTLod2FcNNc@Yw_(na_q;I!0(c`B0z>Bt)x'
        'SCmEU}DF>{=YKPaUdgy3}nP$2gVN{ir<QbWTqsczQ4aNK9iJ$EY_uLAauw`0wh-j)NLUBt0`Glw@M2#G_^@n-=7iBzqM%-'
        'PS|$hSO;4QdODCF8qdb)c;@#VitBgP38`L}z#4T45P!A!Cr#}2ZRyj^g<-v2aPM!y)#x$YjGs*QwC-fj>_z6xzN{W*!x~3xA_ht>'
        '8P$<f@l!}$Hk=XSJBPGu#Q@=>K^9GMXw`&HS`8R4zuPA9wYTkz`83hGlDSfY*|ty0rd!#4nS+1adn$iFa~l$pXcroqrV8|rRfR-'
        'k2v$y{{ZfxYEd%j^jfs@`-=?RJvXAI+->$5eJnYz^Jrl+_3g&~DFnkE(M+{-'
        'yu)&NO;z01qWyGzCC0H_9U|<3PK}m#!tYi8#PkEgk2oispDZQU5y`L`lX9x$SiqDCv(U5rQ^K8-'
        'm+u}K|8XJ)@U^uImgy7u9PCSqX%LM<xnhkNS_B}CUrJwWtIFz)2D@n89ygPe?M=;G)gXBrwS!!>_a;@6zoM=p_nGS1e{Y1ndI~>h'
        'gFlRtN#@bk5S-%eLCFh&ft55TvYhon)Hl|Jk4w^Nm*xrD0S6c;hI-;1<sp90+USq%d2iD;CbBZztKl=K`KMV{`B4|~ra-'
        'P#{mI_CxJ$RJ7X7%3Wj>b(T2U+o{TU$Q&up(?gFGdU-'
        '$OKtq9S1Q^)_BLkjF%dW9@3v6U(togIQ&)${(kX<NH&`^bvcXXiN@OYCFbXbRW-<Npgt$jgtg)?qh&Uth1<jB^=ArK-7qp^i;e-'
        'F)$8EqIDwwxZ^nN2vv5#-'
        'CVf*4OAT`jn{>mVW_|Jd^*OP28hhhh@f&1J^tg_AHWnN;Yfu*ZD<2N}aKye1v4ZRHb}g{gZAg}AR=<|g_oC@`;#FIVZ#Ax^#$Ssg'
        '=EmIV*n$retSFmdtz=<WQhS*y1TM|rWceR*{`vO|7Z8*f9~Qn|6&RdS>FFIqPuuP+uBAm<U2V}zZ8F769x~8_ejT8fH6a6g(_gTk'
        'JZ3PHM-'
        '9Vyl%uSn^6%k{8$Os(L;DLCxe*&3htEpMX(1^%xvXIRf)K(&67cCUh*jcEB7UwzoOqk~x(!(?_{Yl6i?63coN!Z2?S=#i_CAtdoq'
        'w#3d-Ym`{!$aq+S+uf-x~c!UC^!DTs%$<tR(04)UHSF3|kI(^d->2lmx-'
        '`g+&vXZ^V25?(BBzNnmqryhin+mq|0`5ADUgfjzL7eABtH9+u*jjl~n#OD`lfZ^|v}7ToP>Mulr<nAcSq+tEm+T|?8liaUPWi~C3'
        '6@9P`iKO!<4ua#>RHk}94xRo7!46KQ5px)2as@faguA|Q-Gc%4D8nU&E4OxTw(8bagOR1HOojta;-'
        'LSLn#>hd#7&l@tV}}i3mG@F&We$RbgPf;$Gk1O%fuZTbOL2G%oQTKZ(Rj9LFIho{Ra#A}@b?jZ_p4QpV98y+ztk4rBb+b15GWtJO'
        'Rslp)B)|Ljx;kENwb<QFsoIaPE8EyW!RL-'
        't@W5}+z_YsE%9&HlHILzINqTlMF!PbsVTG5)s(!IGg!0OS+Z{vnSq7$5Y6qVts^s}O`AG(X;!NS-Nlb)G}q^<jR_@VtOWlqiYsHS'
        'aknv@@Q?f(6Tkn>qLh@4^}KvyUfcH>O;aNqm8n?|S{ipGu(2V9^|ev&3FQhOC5kR@k(^o9)dpq1Zp2ua(^5XCp>2w$wmA)S%rG<S'
        '!muGj88dvK@X}C%JeRRHCXq?b?#!7NLXh}N|KJ3I#B&A5WD(>MjK7&J0m8vSwd=7|dVHB=F8^QZR$=c~{YwpeMH_lG>PX`zLul4y'
        'C<dCgG_6q&Q^Bf}o*tdmIajwaorI^_$jtU>Zonk1dK3)lOxBPdj4;w;q*+tKTpc-'
        '>8p`0drcCK;%L2!~*lIPTvpk1|hGx|aw5(B!VfE^A!OEB$b}jiZ#-fsi-'
        'SKU&zp}~;{X^fU_eF=>+5EcA(73azrCGPiW=1xmuVb0tyg3QtMb-Co)%U_;MH@HCtnO>pgcn_eiyUm(EZ(8}&(*OP+)Oo_(nzljC'
        'dO?UE;SfCdWd+W0R(!xvpz1J^tEXWwd_RCCdPC(FkyN#V=~%xBIbWIcimA@Uv1iaYpg+}&oImY!_cLUlo>#fVgVHp6~&H<v5VcHf'
        '<}t8p)<_DP^F6v5kJugMvbD_OEd~1(k#&=o6QE{+4ncfu4ngb{@B&?eVp^23v=c$^1SbT-sidZcdr~iVn>Z8ov%WEOBK<CK`e1kG'
        '{t_V{;Br2s&Zh-^##{x7WleuFwx*6$YU<TW~`^r)qx3pzPq6*L|iT$b-'
        '5VN(n99y0Bo5i#)ipGI1#%F+o!u?0(oNTwiU?Rvjzb|bEIt!qxvWOc|7U^JlLvhQV!H%Mt<jOt}gC4Sd$(#@B3qc7*E4osy?+Z9@'
        'IgGrlQ%Fc9S5m^ym|qyI}MB)mS?}7>mi<7Zd-Nkr!ju5}2`)_~Mz^2?M^acuTtdC-MiK?xgbsM$jehR%e@GoXL31_n(1<)2CyeuO'
        'In~UD)AInoy0|8_-'
        '25@olEMI`)njftU|#46(%Z(I0S+q1uk2e8+w@25ZQFxp3UUBh4?gS&WtQqp)sOG&ZeI!?!!~@!j#iW9Q1<STHFRR%~;O=h?$ie>`'
        'T9h7z$fA!4(!SZs|T^72mfxtsmHQJb*`OD2jS*{}?5dTdP8=fQ*Kw!Ie30m9x?MFpm6YS?RTfSb00{vJ=72aBC<F!!r`>T}zJX8}'
        'yC+|ukFr()&O6@B5WmJx?gFP%Oat4JSKl746QMwm6x8uA78G}j-'
        'C?C_9uG$xCIDI)yaR56kb4Y7>0^nT(2i9R2R<Q*hNhRSEGzSYpcF|HoU>2EA!e85;8>aQAzpx(NlaE?)7xQ4K&JTtl{;)~%}JyIR'
        'kJTI_0%vs4b*thQ>_D7c@HscWD<wp^jSc3H2LwNkG8>bsCQ(oe*Ej$g|Hzi}DnFoX{bGY%X$RlgPk@8@#riuklwn*8q1VIj#_$I^'
        ';uDY63|GIF{)`A83WK-2Kuu$b8#48Z_8Ci(3vl{qbz-'
        '6Atep~Bjr8b0FJN~pe_+qdZuUr;(bXWL#%nkJITQYAprcIpzk?}Ze*P(gK?8mT}y#bzb&$djHMLlyYS{?21l>Vkx@-'
        '@#zj(9A#L$|vVdfXgHw+ity)!9))1MDS^NhTjFAq^=Rt&J4&8Hv<qBdPXxjs6Nz#36B%kEkJEVw;98b~{cajpzp+#~%)Mi?Aa?fp'
        'zP4W96!?*ttImk(s$DxY&%Ehi$03^Aif2TTtA58)aATpz_88#AK8sJ*EK5XRL!W*N(KlDVBQqVu70{^$at33+&)&WDOq^A>0jY5I'
        'SWB{A@*V7YLELHyfM6;*l$_Ktfy$@)m}^dri9gvB+Hd>3e|kOL;%av}wXoAwmAPL+2Crlc)4qm^ndUE`p(<6&4ZRwd7T6$Qv{JV'
        '--63NF(f+=c$-'
        'ITxO0i`vtkArK?E8pJa1U&*Gwvt*2bamTJ+wAibG9Mw@cLgoZL7$qdh^sw0B>$Xeq1$nmZ?uw*R~6N(^qSpg$GS5z0*Vbzj#;L&>'
        'wRlb7W@KMmAJS|<i9N!#>#W$(RsJj0E)en9`@ztA<HC{r+jk{=m+>Y3|BE-'
        'g*WA|PK8ZX_&p`(qEr&ggxb`sS&bvTrB5+$kCc=7Z(4j(>;goHx0+-'
        'pPLcg<M1VH=`$?!qs>|AJ<JuXn`)U2K^*f79o<Yisa6>m|Yd+|apmx@>LTpvkiMQ&-n!Ku6COMl2I-'
        '9;J#3s?A!C0F|T}Qwh5xG#8HQ8sZ3txJmbY$knw`%6h*C!|baw`!USk;@+<`k)WcDRMImk6ihA>N2_7o@Zng(c-*-'
        'wk)2r%g}e&E0pZZnoCqhX(WsTH;KDb7BZo)+iL?s+UK{d;`ol(nJ>+lT6Spl`6pDbEAy8D*py!W&N7aqnkX~p;>CJm6y>%ZIH}9h'
        '8ax;pqG~;r62U?!D<61`>#Z$C&w&RDkhd6rkCdylGBkz1Oj<!C<qV0Q-'
        '7?Xnf+7pn>4Z*IZEBoXb3gl(wP5Y~Tu>WsAUKljjPG~E>Do>6^nKT~xlE`<8^eCLnj6}YpEe`z42qaP8OlH<fwGEWd*dAf?QNtCW'
        'n(~sT!J?74iv4~ao5=~YA1qO2Vb4f4#En!%0{O24Lq{Xc+Yh^mQ<l$Jrrb|RPs)QVvlt<>cS4sn362JqFs09#NxCMA{D%vT&O9U1'
        'I4sz+bs!{fVnThLGjtep7!H$!4%kfdqTtkNR6Tf%f-BciM029(+D#O<+(N<iTTonSK^{deMGl4R@-'
        '^l61=nsUqwL;89BOF70cR1S183oMQ!^?{52ILmaG*H5w7)RB__u<L0?Uv4=cn$+78XN>_1vl5{_CT<-'
        '~MPjjaRphy?c4LuK!L|3NGbD;roPbNFa@t#^xY{Jd8|>jS^Kh3Q4m{X<lTH(LfP#RuSbOg*;pw`KoBHA<{#)AbagzNLTMh_A2rRv'
        'FVU!Rbcm)14xOLAxn~vOi2NfB6Bc9><b&Jbyq_k3e3$=Wn>8#wl3T`97NK5C^R>Px1K)XuMG<gO;~7Z!eHcRXbl+(M_W7044#LAa'
        '~Dw1bP2^YmNi~Pe&c!Mo%<g0bLXL;v4UQ&X!-'
        '$_=Psh`!WC53pM_%1Y~)T5(Z5{_={o9YF33kkNhS7f{T7nwjQ*^68B(G%o}@;nYJFJC`Q(~t@T}g|`W&;Tm&*>nxOo`Qn=8<MwX('
        '14_L07h8;APtpOU}3e=O%++qshdV_(nhkJZr}NFi^TVq}0cBYh-'
        'u4G^Sl3Ui(n=@=_SZQDz8w*s=Xa%5+eAv=pkNf9#0BX8Td52^8a$~}Z!@@C<S!r(++%7t{fqaFuq$s@_gXKf)JbJo&^JhK6|>agH'
        'Nn%<dmV6Vf5x$0P0Q2!aHN%P^$VX)R1i$c=-F<~>Y-'
        'PsBUUBvj>$OvAfH@)~gEHO7mk+TC7Ru(996hbbvhQh)EC0ZJ&(HnzueQjK~)<?d*DK6DFK$@<=H=Fh$CL;OIG^&-@J*k-=uP1-'
        '%`)j`Y=w4aEeqQ&r>L<TFsKeX4$MJ^Z?SqpP^>|6&ceYgG`NeXyH<b-'
        'MX(;S_(^A!UT%Pcbqifwi&UylDtR^6Ce<tK<#mc?+tP};ZlJk}LXA$pg*%*bC1UaOs`IMhR%=Zo;KcuBxpBYazzlO_4vyBzLH#4X'
        'CW&n3}71D{S5OcT?>v18XaMsg<6NNMRDS@gQJWLGn>U09G%GaTA0&`B%4l;8dl7!?f-'
        '5pUf%Lm2N+#$81zUA+XS`+4(0acu`;Glyve}}s<UU{3L#+-}Ro3}790OXPG%1+7cFOrrIr0mbU%bdUdoOd`edvJq&ru|~2diS-Oi'
        '0*5LVp}hl=RCexS=)B0vcC0)@`q2Gs~=rDE`9stN;!W1@i@@kh=ytzOpF~Ma+nA!Qzz`*nTYiGd`M#Dki_L8IZi>5Pa02-'
        'ZCj&}ctEbq$y~1)q{qpV6884wCz#rAARR2#B0tR5hSR9w#7i1*Bb>#0Oz1&O-'
        'h#;k^Rp|x&ddW(6F%OYPeF?!97mT;!Ry=|IKO^68dglksi`8I4huxR*aGKvEX94<2J|K@LT7*tdL|g6$IBQ!o+dP!phLvLv!n>T?'
        's|%*#&c+U{1YDCy*KdP@%lgZZQW)3Ir_l=$irXs`VarVz~2Hz*4oVt*^X^3mCJtnu`a1vo>b@T;MO{0%8cJV#Ga7EXP`h<N*q)|9'
        '8*fXUkVvTZh8p{v&$eQ?C1Fe!JhgCgP}9=&Q`tv7fsBu-$Z~7uD)0}LKTb1PkCsw;6gr+;U^{bT+T=Mb0H)?@-Z>O>&9eU%-'
        'e`#Yp3F0rK{1KG#{^a`l55H6*`yt;F*wxp18$$)0Bu;xf{?GEJU{(pKv!-M%M&BI#$obuX)LM-'
        'TDZDL38ow!9!G+RrEckK7F?KblAt|S3YYF81Kj2Jwd^66W-r>@RxaCw{FVt;J{fwED8=mO-bduGbc`?{zx6_kDjEc!zmgY4xhxi6'
        'AdWOFNB@84q?iLE2A~3uWuF@VlzhvSvwL@lW_#@!-gW9da|z;N6AYJ*6(ruuVB{Vgyb0+{9h6Nm-'
        '51Ka=90J{jJfveL7l0oYA?_56>2e(G}*2t^*6u895K_W;)~@1?ZVbb?;$}UT<?e8_&Yq6ICcaeiB>5x8YD#HGb}WiS*=@zP5)?(9'
        '_yk@&TKF<b8`@;KQ@L%DaUqKg^jj=J_Pjw8LfxOz#MpISaDnoc>Z-849H(D3X>^9Hc10LHR)_sJG3Y;6;3{r^Mfdc-'
        '@sodzLoL)H%3a*M|JqV(^C##Z-FTjm3tD-pgS9m-shP{mVC?dX^J@FW!vy-LugnS&Y`G0KCXrf#;Ni&RIfq&305`-'
        'aV1RgK|Le!qW)9dI^v<#Tyy2JRGYzf|8;V+`M)j9qrHh?~}JEk`+A-4-'
        'X&tIdssc(6Pb({swabru{iDa3)e?GY4{+=Z1)9q{#&zLV=u&d@OeNMkskQ5r^R&!k;h{5wBRNjD>7hDjuEfME-sSj7N`x*uVf{^3'
        '-lzp7MSF9e?Jv@!GoZHYNPeOVE`5HOj+%@g{yLUc@az`}S$*O<Rl?gnfrtAD!-'
        'ebP?xt5$3PG_;~AMgkIwR4o?Bj+3~Pt^l;4g@kD1wCw{#D5IvpUC{h$)`J&MNw76`<?no4V4nOuOyj*ZlklVbVnFGNAf&Hm*S;X~'
        '4kVy(5OL-si)M8{N<s!wx3KgVRLrB|9A@4SxFf`THfV-JJE+4vvwx(Bvf1VP5H+=);91;I7!Srn>@_XK9MtDi}-'
        'zZyy5`P<Xd0Q%bKzFDIx~5s9!^4Pb-'
        '9*VZue^=%%Oq3fS?{Yt9?sbC5U;QE{;Z9PD%Pr~VA41%tXZ`lAtCc|<N6IqGqU?)B9oxVD%$=Tb?E=;Yw$k7;F&YSn6=d4z`(w=L'
        'Hz#{d(xhXavU!`j#wuLWNK;RH0kqH@@aE;90X`;AZJYkjwDy$-'
        'kImfi!T9Z<Zw6;{tm=X&dNE$dp{1=K5>$_zzCiO0(hGX@Uk%p=X2MiOl*kPuEu!zE%8tAcyv4S@Y=_WIK~vc#5p(U=d%t5$l$ZFO'
        'HTut#$4Q+Zcm!k6tz|cC^XZD*|0AWG(7+wt{&JDz7;)Pz3-'
        'l0K94h{B@Kgj0sXV#@9*aqzhG_v<`DkL(V56eA<UBs$O9BApO<6qqq%UV0X{-o*p3*9H99&-'
        'CCz!(zz}~o;A7tyRcugG!)?mfi7nBXqoIM7<ii#d|M;@Wf3aBbq43hBUaYT&38b4QG5G5n!N-'
        ')37gYZjayO#fO@KGv<M4dqdyen&AWucy(&EU+Yd=d=nzFEiJjJC+c4(jNgj;^LsIk<;^+{&<Bh($o>;>@TSz=fC9(1=pL&Sy%<R|'
        'A1Jg+WAvn-=mB9V+8)F}S}8?Y4H'
    ),
    'bocchi': (
        'c-riJ2Ux4=b>=iX<CeruoXsY75^u68_QuKDPU4K?@i?|8p0URs&&-{2d+(K7xDB|CcImzM-'
        'a7&W0)Y@}NJ0oi5eP&VAUdf0(!1yT1v7WX_S&AY9eX!=p8t_h*L%)+&wI{yzMsb)`^~--'
        '7Z*SIjc<J8DR%hL(dy^tIa*tvVvhlMoIQ_S@7(^c%lo@9{C4fy^(5VVa{K!I;K{$1-'
        's_3~LiB@OKK$ViKX&ily*KG{>G0vh7sCDhFZ9+lU+8OWJ3p?~d$rd$z8M@G{6FXB<~}YI3jd5S|HKndJn>`k^IviC<9_bv=l2A*{'
        'hR&$IN`Riu<)m+PoIAA#*G`kvC+|ar%s(Jef8B>@#-tDmV||cohZxAzhvrCdiA$SyoO|oi!qUryRLeB`!+Q-'
        'y?*`LHQ|8+2lV^)?Yr-'
        'H`}XUyvYLPRFFXABWf$S_UR&_jHrxNaasB%GH^24ombdoq(S(GCjMUWB9H7Vl$M*A{dhdH}4vp=_^x}&P!0$f(<P(pnRI2Y?_VOx'
        '^ii~piNjfp7kjn-eg$KU-SAX?8k9^+$m%POL`#b*kv9|P_bX{3ZHQo0l{O|<%=f~3v3chY09sS0n&Ttu<__N2J@H~CIOLK5VJ2-'
        '1m>wOn{2aYZd4!$+3()++@0jC|oimKl@qwYJ;-'
        'oL83{)_%WL2qVdWz}{`C0L)C!H8UKkk$(i&}V#@y&ucpcz?O&x6|i6xs<;|73LgGOHZ5WuBo#P*EgJF__O;}z=y_aoA-'
        '{@w=JwI`mm`Qm|N)?Y@5>#oU&*J5@4JL`b@y^Brs^kVyDJs?daw>&9Do)F}iOCmTrCHa=+<Km@F@__e{>n_{aRh{0DMr=knU36+L'
        'Q|y0WC?D{sdF`NaPZe$TGGz5V{Iu(7^MJ3NHRu`$6W$iKHQgKceJpK1{IK-mvyhQO%?T+kSS{t3c-'
        '3|p#xw}Tz(0hdEFz&W*p9H$+|a;F9hZ7Mjshh3a%h(q5vFk<0tF)QzpkZnK3-'
        'v5i=`Qpc_D=Tkn)!nNmg8|Bx);s^N^U<~*=YLyhXy|tYjg6a~U2=4Z+P!w3V>D=vo9midmugx#^cumb4V*)vcRLjZaLRtSQ`yfsR'
        'R)gh9)RZ<gi}q|nnC_>>x@|I(qU2D4F^4DQxCaP?gnzYx@HbzR;;QF6Ej-'
        'F;gzw;XV~XG^MfCJLakQCEKW{A+aawTXcT|W<0Gw4{lA8N@phi2>xW%kT@VNailn5Ze`5D38X7)p*6S))Iu+O|6N2l~z^UqUIhB1'
        'N%;_+^bEph>2Y=6PmwJ#tIQ6y-'
        '<h@vESHaOUijk&HgkHG`ZH<s)abRcfK{2(e>{A*=(yy`4udlCvUM`W0N!ujW{F0I{{3KoQTYPyN`||SgP`O+V(lIIY=ZDyR1)*`D'
        '9q-'
        'fkx(&lv%&2g35)J3<?sr=WxAjgnagPBGML+DSpM?LwyYT02Kyl#e8O935fmPZA^p3+$+*J}5i&?S4g`Q!zOV#hf;3Sqh)a#18%5S'
        'spLG{EZM3N3cadYEBYHjVao;>y2ZG-pteOPB_C&=gD+<CmApy0FPdcuBi1dCZ!4tqy8@reQJ#2+)2ErfMH9P&OM|DWvt@3sM_e#9'
        '1ZpH<z5WtAT29)_JBYf8_?x<U^Z`M<r}z@cXZORdUPWmVmGcD_@aOnNP;yvkLk)}7zZS5N)6W1p6m7S_?xfrNyF*LP~49+~VjW7='
        'LFH)zCiel=%n=pfD}yk&iut7wL^tCw&mycLA+HulU8Z`*>!gX-Nja1*YsZCkjB|JO7Itd5ysqxW?a*3)frv}YE=-'
        '8Tvwz0am;%7xKsOf^YY4HCuQ?0om|l#H)k3ym}eq^14KqnhEjiF4@SzjI<@Vu(Z{0b%~ej@F);nfcg|N~7D<4Pdig>>NnQg0)Qww'
        '~~Cet`jRwU4$d$RvBR}Cx0ibxcB0(cqAUk4lGZsNVTMwhCMbQ9<tMY%flut_m2?X1AyKHU1dET4ZtYn0ytqaO>>YBVx&kQ8X6k<-'
        'JS29nxFNR2MI~K{Hm%iGQIrUWCIqn%>NnojPFZJOLz0wXJkD6_~TDJrk6+~SCu;0+ZE1{{4%u1rSe$XIyA7<wh``nJ`SAne$Vj}@'
        'V67j4yp^79oT)$ze_@*7{|k{HF{!#;$cCmfh0Kxq*Y;~*SUK~(MmBeqoB_p7{?~P9?C(^O}V1Kq`GAp%bzUv^W*EXWUBw-Gc!-'
        '^^znWhu;1aFd;b2fQT>nF+S*KBV?;&qHUE%C<GrTQgKJSbH(F&V35~>jOBcfci;W#vZ&MQH`ggE@5B|KJC@*Y{nz1!JPPG8pg6?+'
        '_{`&HIOtw%Q^?2}il0IU$EqS%DR0#=hGu$f5^PO6VG79K9L!LNdHc%TJcCixb>iU@N-'
        '@)4;KR^GwDJdym+wS8%{u}Q1{Fl7t=l5(&bMsn*Kv2)(nQ|_#bqu|lZ%&E3meHo>(4loJib^3&$povdw%WR})Yu8PocaDc_;bAWH'
        '@uw#oR8dg5XN@Z4j)miMp(PlL+{Gb4&o*^@t7&A09%B=Lry$I_3>~;6XseZJYVf_nM<K}PB%$hy;9kcom$Mt$LGN_&pb1?XV0GRJ'
        '^uLPzp-(!-'
        'OG8Lu>QTO%F3a!5#wrBa`IoZ`x*Yr<Kv$ks}&8RqX&*=h0EI2jmp?KEVawwCLURBmSd}34HxhGk8%(B@U{)!<{yOzZ%*;<y1>C~L'
        ')z29`##IZ!{pbLlgTdDY9TE7m2mZ%=sgCprPO1(rU@?9(6&7(hDev%q*}MJT{=5CGV<5#_b|V|eEIU{UU}t}B5kAgW83-'
        'R@!v$>XIK|xW&K@FMkZt(9cTIb5BNRJuJtALk!V%JDN;I}ZEExin$VeDK>kO0vR#YS79}|1{CDyGBmBd1sYBlXPAsS%!JhFC*<!V'
        '`2Lp8?;{Q?Ne&U^WCB_@u!Fm%8`kbkh9BfdIv5n1vv#w#jNs3j9JC|zE^EoUAlm_P(@z$7Hm$AM6^Wp89{hF_@@4ol;uYS{dYO(R'
        'LL17^w2EO00?I&#&#eY9v)og{N$7K^L+-'
        'p?dHf80&D(V79{=P2JVV&w$=D$CNKmEO_H^N5vIkqv{iG!VEqn9|uY{3Tcc}Ykt)m!BEx^WoDzeBEg1BMC0e+WyYacA<XVV@xU*K'
        'Dk(NBO=Tjv=bi45NGuKr`gtlIh*1PQ}Lb^yr^&$2Ie<r!QT)lq8eM-quLJX}rHRv-'
        'G*F#6(MRem<*b9w(joN4wtI6|F0+>?Z8t5UE_8s2gMAPRI+(0K#rdqQx5do2}2p>wP!*BKIDC;kJF8=N`Ey4&K&5blYaJ!Uh*Gy^'
        '3V-`=}#5g@Fma&yaj404uT{dS6eUXfmq=cG9VK^)RoQ76lTllSXyf?647cx#)hU#>j0bdtp$hF0kKq{L5ed(34L-'
        '`PkmQd(*!6z3=V+O^X56w`I9W)7Bx(PE9Um_kHL?A9`%}p?xue@-lD~<Mt+*+tI8fu2Dl#Q->)*8$iBoll5XlO?Z-'
        'hm<F0|mSUwt&DT#mT*KReagWS{`<7;a*F1L06LyB{#ujOL!he1hT{-'
        '2ryk{@g<T{{#3N5L*=wo`Huy*N2Fkd5txuAycqq085I_cASNjKnf!8W}>Ih*h|&ABKZ+{RAjDEa*-x8wMUyu7?WB;4EB+9va_--P'
        'wEou1}+Z}0QEjt+lT!!TQ1zjEc<rB!8AUrsq}wNjT|q=ZYTfVEu#QGOwuVl`o|Ar9yx4cP~`w3qPIqdGDHtK_dP<-'
        'ptcyLRG%@ZZo4Vsl~&Ho~6$ZP${WoOW>ZMciu}Ff~gMeda90r1>#Chw%n6TGHrt|2Vw|*_+-'
        'g@zz~zQjP4?Q(Z>fHBl#q!?Fn1rX6;w54hzOIOeS`tFjLxdc$kmG0x|K)2B~AICbV!_-{%Ku(c|7-'
        'P_c5)6zfuC3ZV3EbJpG8R;T!bq&i+GLCB`P2Ws)5pj>9UI=X-'
        'aSv(CEy{(Pq*J!KdWnk$VXA6IYbs$y7})7??h)=`HL#2M`vCFOqLqK##p6#}-'
        '^syE_+!g~=~gA00)vp}AA}8NH~lz*uU&^(&`xzRTSJ&cbzB-+@=B-%o`ZvGVk>?AmT3wuhn;E)Gi-'
        'z7u#L}fj=^#FkX)6`{9LuIp?i9I{w6jycD1pw@jtycu@ir$?%u!Cx3ov@+@F?_aj{z=BW<bV>`h8Igeq`Na;k6DXfG(jOkFEnq*Z'
        'KGb8Zp-HqxXZ9Vn%msK0`^LT%(VDC>PPO=P1w%h_)N*VzllDCN?%6>M#5R2$_B$CjO;50~8uE9Fpmd?M=a2SHU@4;bfApOlV(i`R'
        '&ACiwg^BT*qKI27FABskKeE~*P`gui`ljlXsgH#z&p-'
        '0q<Xm=&5Solf`3M{CQ1{DM+}KwvPLOi#aO9rf3X|MvG8XzTPIZ0~%F?`ak{e5$gx+SFYmaBtLixLhrSJ@b9S-'
        '`XaJC@mWf$^lMsH*8%x*qE+tC;SxyXidt-yol-nIpt&GBM;}0CLJYg2F-'
        'Aiow$)nIEnAKSYL?c;V!Dz7MJ06GyEOICnM;|EWl875=z74dF?YrI_ubLZ$g$=L3v;dZhB4?<>&!nJ8{$u9F!LvrfF<W&B8&S<1&'
        'o%2MlJ{ir(n%S80yH(?@3<^muA&>dVBl&}y~&AGOPWQVe|9Ae6+Ygu>rrydMz}@j_RZ6#C+7H(FJ23gsUBMJf!|HbI$L2rz70yLs'
        'MW`IjSH?R1|gB^z7xx0C#wVasv=uQ!>WGdmFGJU=WhQU2Y|3-mh2#4PXsoYTqsbAM$c7OQKJ?|UCs$|-'
        'j8`Ks_(grB~M<u1}fRR0=kTTn^9fRPzEdq{hZkd5hmxB(CLu6}ks#<_<lFrv~nK8kaHfBzp86co(X*VhlPuCD&!f5xoc4)4VlmOf'
        'ihQFUkgyFF3YAZYAUDBa^F^&Hwf_`B$EkS)|@)tD@A0!Z)M#l-!Djg5GS@yaqim*LMaWw`5$Yq8i$cH?_Ao;tumdBHYh#wNuKC-'
        '>w8C;7kKV1nJcLUq+Nar`ibsOH)nHK5^PIOIj7b$Z93s;WUlTmp&$L&>jau}-fqicNyGyN}nZ4&oZeqy<jG-'
        ')%7S_;Uu6%T2jpO4VZ~fB*Dj<X<f3GA-'
        ')w?_U@m9zJ6<8ZR)v`*r7mo!tMhxGpNRr0)Cdc4ltw3x>e~mpHG)wI%3;tA(&{mciZFg-ya&nO}+}K?l&L!B(dSe+T(K>(9(KNFX'
        '8p2j2@D#<e5IFhV{G?T82eow|$cz`dtFX0`E_!m~~T%EzNk?O2~0#Ykfl%0r?F-'
        'ziA)OR!`dM&ixe7;co14W=Q^ErqJO5in66CfuFV^KcGN!Zk>?AX_?yNTUvzT<gPQFlu{W;p=$4{=?gAdWXEcyxNF^u2X*a%CCFve'
        'mmwq7Fk)JAsZO`oT#z+NQ<<+eo|*ZM@%LMG5Iys_s&Ks+znk=ZYTV6ORz=y#6>!2gY@~PLJue7e&Q8#RST3%7f~Lzcj|EH<ySD(B'
        '=O|p?f$1z(f{MUiAQ>LeEq5&<~8X2C~?=sD6;Q7fRk*}Q(ljWp?*wstB~&Z02rFVxKN7voC3mp0vz*yhX2?s?B-'
        'cGZJXeXW{RB=CpTzzkM$1Z?dTv@@66B7|H;FL4<|$-'
        '(W_JwU;I^TAwSZYe%mv~te?jGzoez*3u(22LX$@G`;9G)vpQ|JQ%Ahtn?*Ph{?0}jHjO51kj}Rd@Aj0}!9}{CYf)ldrN?}Sisydj'
        '^TvuM=nJcPycZ~DF7Mut8LGutEHGSoe18J=JN=5Co+wDyn<X+#4HK_yEukbllCJ?KMN+7xlyBigNmLAaOX~PsQInp7neJXb57@^k'
        '7qH$0v%$gw9IUob^t)Ie&)m~DSnTor9sheeAUH^T%g^uI3Weg0*4Ea~{3`OmwoM=ZDKYR=rCR;@?6kChsjRKQh@=aulw9{%nE+_%'
        '=KGm;r-Sd^j0(lj6;=Y|@2)mA#+51z)r%+>_wo1-mN#IijI^g_6sGEC1fDp98Nv+2|39%O_o)9r(vxQRPj)FVJv=}KnG>R-'
        'A_$W*up-kz)+{9WH?d|OMb?8rIQmA>Tu_ScCi)&@7T8H=IVa~xe~$9&HBA4y`264JUhEmL&CJYv!7P#<F$&xHwc)hP?Cg+`m^;h!'
        '^Ixv6u0H=Ohynh+o_gx3$BJb`pYL3-9}cW-JQz|~eCUU}4;&1*eDn0YYT$2+iwkd5RhGG}VwF=GorZ;4G3iYuHl@Vx4k!JVLG+f_'
        'VyL)|@YlgD>49F{j#<|4r`*f>4n0NH=w-RGXB@p`r?hL{m?hoF@ZaH>_j1k-'
        'AMyCJJ_H@;9>lbw8;g@B3~5zpD9lHDdLGuOmaWXmLZ4cOfnF5~V<I6dE<>NN4Rv`%#5GgkOr%9g-'
        '?E;@&blU_=ezpcE7}35R9*kJ(y3`$YF9ZIWU}8aY;JxzOVF%hykA*a5kPt1zdc$Peb6;rmgfWS-TU9?E?jJ?Q}u2<r2H6~UybA{0'
        'es_=s<Trvv+1|Ka_g?&wYstr%C$;oTXYIGn&ogd$oaJ?+XmG%RI9SuYNDL{uY>d@`J%Q(gjJ?b8UJfXQ5+HlX?i}OH$#_Kj*{Cx@'
        '9>Y}9sYTnZxrv;#r$L2J%7gkW1TWg7)i4(5}wvM4AwMaNz#qZx?0$lEo7S!jP$Ee6d8eGp#&{O<skpY))3Xb{j3i-'
        '@J?TwK8x}b=OiB*?vS0eYX>7RHV;#M>&4>f=}(7NR7v^zU)%jkpIZIHUs655*K~L8_#P|B%UxZVw?H#7gp*-'
        'O+=J#G?yZ}F&ZAMut9dJ!C>yuj{N}UIO4=){VWWDhEg_Zfw>c>1vObw(ei7@<N*Kw%x0*-'
        '`wK3h(3r&NNYA`Lhb}g@Q9$vnN&a_;h-waJw5o-'
        'MIz)ZZ&*2W&iAKQBL(RDG`_F5N@zh($C%5Kb?jlk*xu)c_q4l(5#Ii%IKq*F;_u3G5lZ9?DNfUd$SOv!uD-zbJjEXSOLtp|AedmQ'
        'NkmnYs_>^o|k+myq?&UWZ0+|$*fPNqM?%4%v-r20>-&CL9fL9GiWo%%b!1pj}Mt@}Lx{CD!_W@lJwV^8Xzc1MldkT?m1iU)8xw-Q'
        'P8P>N{{SA)YaPMUANxDkqEs%Z#QN4<>jAB1h3>dJZvW=jNA11S0YyTWpDEyV(HkGoUL*Iqs+PD93OGyOOeWQVrkV3?c4@6taEm(f'
        '}g)xP?-*It<B<Y!OFKcO@7>p50U4_2p5a4pXA_)qqzF(K}Pgld3|g=uihq;r<2)>@iFNn|YLiyl}hRwvt)=w-'
        'Q!^b+f>I(OFH=r(jFv{ct2KRA-|)evSYo0nK`G^tk9SSnV$%Ey30eR_J-{Ec6N7UkpT;QoUdW5Y(brf-'
        '1DFj^3zn?|&89sX^4+$wEB@`TMDKeFlyDz1m6su@F7^-'
        '!gghL=!XOPYU!bc?Nj4CcZbm~zUAYlte_HJBkE(^V1vR6DUgoVl(Q5tpw(Ur<i`Z-O)-'
        '1B%daOg25@|7^yAxIODZFxI3!o|%*FbzWu{hX16nlb`)rl*lQ^8VP68GVAl09~r<<vlwzg12!$BaTey_w32Nc>(Deep*|^<&%Y}a'
        'm-74ydXH`Vw{;i$Y_?9UmUX$JuHNP#8)h>~iwxr%sfD-iWEQ=}e4aGW|EjC0xwf;P<b&YPYP$1h&qj<GN8GZG4o)mnBV}w8absJ!'
        'Csg5fbvrW5E@VwPaWky|%A8^tq*Ca!O0Y@#akZfnTckT}<g40@B8=n_KZ(1E|FxKG?LuEolSlhd?v>?~qU6DS7)q;ne^(@Bp__E0'
        'skRv|`rUSZ&cst&CHvmzXFJ`*^KZ{yksTO5;;dq-'
        '#Rf1>@4q%aO8#wui#W)(XhC~%1uD|gu{3Rl#Y7sbuLnz0R5!0IAl;wdlQe;gxKENzH46EKXQs&THt(@D$}z(rl6~$o4dJqhR4!+)'
        ';kodVx(At!qU;^*Q&LhALmc#(50Zy>YTFlH`2Gu>QldE*=ZZ_p$CbP`q|LhESJR36qF$t$Y$zZqJ@POX)%kfaX>~A=|BRBhUKU9B'
        'Jg_BFLK2?=J7I5U+MhJ(f<j9eDfoUGn+>drPC|8P2$bd3{JfhoGY^L36c`&@Ns~`wL*?l+KtG1K+jppL>fn3S{OohL2Pf#L)_NF$'
        'W%A+P+6K%H(|sGu*rXiX-O-AwtQ?f2q+!`IO?B8HEM}@pC=S>~C2T-'
        'VObRe=MOQ%uEUhx0$DG@ow_^i~$&B1ks;9*|Zbc|VUPScE*_HK|QYz}ZSv|lotF5g)Uf0m@#-nqu??>}9|G#$a+Gmnel34<9i-'
        '#@l6X}&Wo0x|y$+-yco<!`>DzfGY|G+4el@?=IrNsc%P`%{OYXY*HSc7$87dpwGUF2UL8+2n$MH-'
        '0yX8D)lA9K?OsSyvMXcEFo_K{~7K%bk3L7@n?o*~Z+=r;Z-_X9Cl-'
        '$MAC_?cYCj_%i+@WAUTKX27VJU?d|Bz$L}lD5J!K7uy7FWToWg1x+O{lG!^pF5A3dv}nP7{}Mex#1CfA5>S>h%w5=Oh>Wx8iqg1?'
        '{--'
        '~tYeeNk4>N$)^S$yp9kJI53>Gad_`mJ`100YGVJQ=>i)i}x;pX$>QH``gz5g9w{9uy4m(#lI%|)ZhAW`04;Ry_kWA7d(zuLR(j%`'
        'OJC5|s3~1WAFj!cJ{(?%_gmS*mvqBobJt>oNtqyjI2e$6TdOsYC_jXU;Gv?-Pte8e%HuTbOZ$nRE1s%m0Y8S&se8tweSpSV-'
        'o);Vr9qZYU|8I`6wURNmH-MjY^F4DB)-I~E>gsrIS+`742w0Gxnh5`E*Kz645nMTZ7}t-'
        'Vz_Hg}#s2TTh=VV_h``I25qje$2CAE2YUw~fU8868?KNgL*KVWlusSh~QsOZBE!+m_hTxmGk20_#OX>>;XJ`3+X-'
        'i8>zn`6*9k)Hp_<{Os%zl^7UpjKn*9U`B6G)`m^bOx&+%Brc-I{jXPDsMJtJm<#%Wt3{rvRGPPV(C-'
        '%A=LwTDwVWs$s2fhd4Qt*E&wp`yAoV@_<z+<@w)2_KCiG7cSE2b7KSOq1s}A^0~I80{Siqrdy<Zj^O#HcMOGrq3Fsl<#p2Lz$ol}'
        'BfKWHc68(61ura7Y>8?ru|e2lYZawgX?X4VZ^P%x6$l#|VHz=Fb7K|j>#Gn6h48<98<+MSz?C=mqUd2H##^OOl~(id<Y0Rb_*v2+'
        '-v2jdE%bhwuy<-'
        'Xhf<HQ8@Kl|tYS(ViU($vKDUEiUS3{!$@adc_nU`z=BeoVqkH!3DL8TDP{QE@`<qUkJng>Wdjkatr$}c%z=S3aaRH}b=xs+yMmGB'
        'LtDvDA=HAACk!oRaN*1qmSP$AI(GunzlqV{A+zh0R(y0z|Gp;6W*j+8aa9I<&sb1C){-'
        'Q*Bt=7cH37aXYiikmbMlNp)wg${{Gt*21q^A;ZT*thk2Mv{Fg#8K@#*FyxbI-!x&leFPA-'
        'I3vA203MivtIbqOM+mol8eYJFXl%iQrS0(2|;m?ut6k8Yty*JAFr{0r<5C%OZ+0(pmk;*$Mx$)XXHt6ftFuMFTT4Z{wetnfVsk!0'
        'Ut7Vmq@h+qXY?`0yb~RaLFqIw^2tJP<JYp||cFq@`ydtGa*}zx6GQlr%t-'
        'Tgvx1(W=2x9r=H1Hk_mxos^5w)r)@eaRb$3Y%NMmxgjr=IMr>Vl4uoLu^9UD2FQs+rp?2Mzju$HGw1oA>g0y#c!-'
        'kH_*}sIC+m3<FLhDPP~jhlkxnIA>)AF+7up-^aP9I%D3o%PR+Pg+{`;-'
        'tr}5l1AN<9apFv)J{@XT~oSekfgU66@{~;u~C4gZZ4&pW!X)Xul0)EzFk?_yTATH8zHnMwVc78j<KdMYn_$dDE?d_kIN<DjP-fs?'
        'g`*oCuiGzOh`WtVkS5}tUS9PyXHDbNzCfvp#6vZ5cPILjw<4O4T^Up$>UWk&AaGqz_yxS_}-'
        '{ObiXiLn1yNi644s}r_j3xDauctaJ4uXmj%ubA=TiOm;tB7jS3RDx%&WsPEB%AU|X${|pV7a<EE*XNzI39DROW0hGO=EzF?(0mUx'
        '}m-qvNqyx#|Gw%15^Uf;ui5|LsKhS<#K%fndk7WtGDpQAHIpt{K<dE-'
        '26Phe$Os(vC&AO`hw@TfiYNg{g@QV_&u#`zrYsZUz(H6bQj0|uE@+2GW-jR>kG%mJorCy{)rELQ0!Hh`smHG=Y68@KEP{~uY!XEU'
        '3RAp>vKZF{}wP2Oul~+GEoS`Q{A{45{jgv3S>vd!$tX)#lTjZ3V9D6qJhmsvDsJRQ6<HPxkAYEN<~;KigPnzCcU^kKZ73f)y9G%)'
        'aT}7xQ}9`oAuC&FvaqK-i(ga98^;bFiv2-'
        'F;)}IP~MTmCP7<SjRtzHd5B_Vjmjg^_V%>}eEBP1!G7Ne{OIy6u%GvZZ+#y=ZCZTxOaF?};zAyKx7&?2u?PWIuJV03R!c7_d$CBG'
        'XKP{>TWmkV<`y2_xr5=l7LLslRb}TjGyDzp&4o*2W1o8jzfUwbH)lyCl21IMXMX;DE4zxHq)PSoB5(T$`$!Lq3rpI(yuF4(LxQ2!'
        '$lS0H|BgSvob~|<Votz3n2x4V6{5>CaX&Q|$?@rMN%e5HDB<eRA=5Vy4NL=(|FSs~X<i9ND#%AQCKLvQQC%q^taV86_s5|ZU&7&+'
        'UPjylf1Epf1kr(km>nBMZE6Pjycw#zN|dLh@Z8V$#`?yH?@FMlszQ5NIqHh@sivBz`gRVkwRx(yjQHwv&mn=d+Tr`r_~=JIim$%('
        '22z&*-v%`b3QIg|$1V<wR1ee@<f17xldZjDvRMk9Km^wo`5bYPeQ_D8@;c;&M{&+R6Us8OdH)~mXe-'
        '>>=AZ3(h$jL90xq68bLJ0zQT&UyYp<5*gdi*B&XK~}c}Y{#pV0dywu#!@``-'
        'FKmmhZuy&`X<h8@C4$6eCexo8<tAh)Fw=lvfbIWY}fr=HC@lkU+&nwC%aXYhHFt#2tRYPWm+CS>^q;N<>&IPuCZoO*LNVuFKFoRf'
        'p{ynNgxU3$aoGQ^Fw&`R1cTGNW51~Dpfv#`27BezLBEY8fvm`a6`)KutXRGV!s!9ls4^>`f1GdOz53lT$BM0AhfUtf3$yDr^9+#H'
        'A74Ju^idi>vE-'
        '(mw4P*N>c8I!=z2FVL6(Zu>$##wA?hcK%jfTFPxjXAm87HO|uVVjs?H6l|LZY?c+?$P~XK|w+1D=I4f@fX%WY>qH1=i+*4qkE%X3'
        '`uGZpT}=_U%gOKRSS9T1D8&470E#daQE^XXv*<|R2&Y4xdly%LiqaJKyE^sXI8L9!RyY++BS$-'
        'Z<9Ei^>ccgMCi$_pcpqJ>DFC*=ii>ewUcKsXfW{WHJcmj2nh|xzY|tL!I6-'
        ')w}9JRfslMvU(<}5qI_6dWV{9)u4+P0y9gT6Fa@b8yyoYYXTe!#VOt;#iVb9^r{YL*DbhyFQ1=TkJ>7~tl?*Rl4unS2&Es!dS%jN'
        'DLsnOVitrc@{>4==usO-'
        '$NjMB9n7g%T5L9DUBI8^`Moh^R_xbrJWlzx#{yTde!o$M@Iy*bx{6#g8uC@K;DK;<JAaj?8MT~|u6n~0w(uorX{vtLZX<l3t>W1+'
        'y>7OvTMuM=Q^uu&dAjXH2VIIvUJ_<u2)dgVtREU4j*~icHG_qNb{xN<Ib4V&fQ!M3!zG*~ydE>}|{iMg&;c~grC6zKZMsZa&{`p6'
        '{@TKQpzz=`$60DYK7%3mb1_h(BtQ3=icD^SmDJsLtj2UHlSx|Mf@tWVUI1P^PZ_dKGGKbB@Nt~k^`}FN=SY8mpY3oFBaV#ooYk8k'
        '{tS!SvuYr9Pz17ty3k=~gZ!avxe0MM0gJ!tt?=htoqGkb>6dKOnZ$N)b6F>7b&?)!cUYCE&?=cVm`1<-'
        '@j*X4|^Iw#I<T>Sqo5BvwR!s}?Q<6MuYTN4pcm0F4g0cknhW3_ov*#|HefL}#e&EJfD3-'
        '^<V3{gKX+{e2;uCqE*=$qt>vwB19a`9|Kf|B=U*91?^etb~lm-'
        'M|xI%fajrYOYntJ?j*IQ6%b$EU6KK$tyzKB<@dE?W6^>+w(;KM&hK-'
        '#{%ARlAomrGQ~bxXt;>{THpCIVZ_bK8C8cMhj@2Cmh4IF>A^D$GN(pq%)!4--Zm-~V)2EyU|Hu(McktwWNPjr8lc;Wmt-jpEHQV1'
        'kphkb7hXqn#>rikq?4+sCa_EDQ<+2U(w{SJ-'
        ';$J=*8viHV7&R0n_T7sY>AC^=`VZ=RmWDPfNIG+XOu=lWvrz5mGROQ#RL1^YlS<zIg{HxLAi+8>I_8<ZzcBFN`D>IwVIB;wC*BdZ'
        'g^u{9XYAVfKZd>xOjewdYN1hDl*%5ODE>6n_C=JiKJco_bSbou41T73F5pX0U4_k99zqO1icPMxJB>A>9hD9Q*&E!AiGN&zN^2M`'
        'u`4?{gv?`>LPw@$wc|F>;GoCI!z&kd|E?IwP*TW9$`G@mCZU$DoU;uBCA98GcEgKqK%jLq;fr|!{dm<WG;w-'
        'U3xJ={dIm}0Q;Aj3>tBe=op)E)fe<KsU`_$SlfANfUVfaTu)=ear|rs^Bc?aUbN<d2q?mcRU$fBNT1QCWa7Bl0+ceNJ>9+xMn6>_'
        'I5*2gSH!f}+urRfN*qY<>-Ui=97!@|K&lLM!FDHIWJ&>Au#IGVFQjB}@yYC=HLr(8v()+Yw=*_@`a_P(m<0^Szhx^hbUV-'
        '@OrnD3a&<FMDIbXu$l;I0~}UP??c|5w!~Ivy(6xdina<VfC!3ychqS!?7?4=jtrQ>L6x__g73quny?4OmzaY5eX-'
        'B(EIk0HtQ3%Vn$9jW%G`NKa3Ml*9tM(r-w$`#_7tcF;~~HpRIx2xN&3Z-'
        'o1PKcQ7Qs|87P`#<llT|4!#szdDgqI?B#r^yoar_U$L5qocp=bNAub4xhgD?9(6l_+wxC(myAJghn7Qx0EZ3O@paS2oZ6&Yj7NF9'
        '}nAi&dv|hl~;<XDiIv*y-4-*$3K7m^QetXKo#X`wN}mJ-_<6<3&$=Xkv`n7u?t5o97nXE77?RXymsL-%5zg;TVFs-crXg7E~BLE!'
        'EJ4c_<I&E;uy~Q)A4r^&$u=gu%Pduxb238u4kwwn<1Zev6xt&M{{Bl40R$XY8t^A#=x=jfb<OW{fJ7^z=L`%(qf}ItFQx;<yEiK*'
        'Z!0H_wQrx-n~b5FpP+Z@Xg7|`TYB-'
        'e}@x_ULVdW4|;UI_WyQy;rlOSCdMYBF13V{rBhz45TUh(>eV5$=bR11J?y&=lnKyZP))ov3SDLeuJ1jFn+K1ep6aq@VUtILJM1`n'
        ';|7kENsuD$B!47r;x@oPDF|^HX%JQwLMdtGYlWd6H8{fEvCSbr4fA&$jE7b%nA2%6NBA#~5=T<}*ykoZd75IYEiD7moMOz$G(7hF'
        '8Ux!aK)$3dtAQWY()9^x9Hc!MZxHU6&&~aDWMriK(4j*-{)GE;ly`5x-`-n8Y3X%YW8?E|-'
        'uI`RkLU^ZzJA;L(ju?lNNdO`LU(!@r${TnbX6M~Dk}K6UDpoq`$5?}^PE5eReBM>b~;+zfU?_n5On4Yzh=@<TJCAWxQTAZMzHJ1M'
        'cjHA3}b%{EVESG3d^uOHHIz1C?@0qCfIBhX%!ofyX768XV=R=9e>yMbF8BS*r4}wupTK}3udvizKHpeK{RINptGccpOLn2&sDIsF'
        'xKZ7EUiV@z58(X47;sW4V%ld?k`_?`0$U3V{rKJ;bRPs^78V36^q56eZTu-0)hfEsBZZEpJ(=*y}zZYEk{+=fRTbaj;+1S)pbBx-'
        'vHa>G}fnPu)*e;*?hBD4M}1axb_}Q*0mx1(iKcLG(ebNh?<m4tSl|UWh3Hulm1_|qF1HBpiYf7@=a{65kC;l8;h7T4<Rlh7~?~F9'
        'y8|q4&oKJZ52||hI+XK?yco_Y0!7&VrB=nF1%{tZRKL|L$Ak%6+<dHu6tcX9qX@-'
        '%<+4~*gP;>V`DR7y_I#CkSN@2Pphe@Y94;yc&f6t_S;=uGVG?yFJs{9;lqcS+xv_k|5^Q^2tU8yZz(IC?5=OdOnHmDKfen0COPI5'
        '8aQ2SF9hp3Yv5>8^L3bl>fn_|DHPd7NV<9rn}TNOT3b*a5sQ%l9p%s^k0x1}=lz?lAG*jt9lWNQ@^C%zKQ@>7*&cp<eQCynE!}24'
        '|1EyLVeaSSqepWyeQsSzAzt703JN3Q>2vJZvMzhp)>KqyOLZtoO2Jrts~hrO7>jGIZ0$?j+Tk-'
        'fIfa<0s5pk(j#hlX_?MQJ{>RT+zvs^nNuTx7OD}z{upoD-zfpwwYO#ATzmo8kphMv4t#6J`!`a*oC)og$cTMF@7%OW8n@_yB?=AG'
        'EW@2-'
        'C0tHdg{F(_RS6E5oY|Ty5^&s)`6x@WRW0_$(&HJi@Y{2t9#e;)!&Guv5wqLt`LF^q&_mi!a?adHYm*f7uJE)3Ep)YTTeQN`oq~Ta'
        'CGtt<Ag0wWOb|~HM_HK+;HLb87XK8Wi^{tH!bksMsZ2Rp8nm_z`=2mtzRY^g?^E#czZm1Qyw}f&m*0o}>K>}e-'
        'od<v8I2=u+Ia}5I+{qmAPKAF2<||rI=<kn^lP4(WO+qIYBZ_!+(PYGgR6_Yt3yVU*_Yhp~!<T;{>?xksNtdR_MZiw+cJHnaT2c!6'
        'dEB+0A<w!G@eu1h)fbgwL)y)`yEHIV3)qi*oOI8P)j10$n!5y#;jzbm9s2-'
        'w@V|5a&K@1<h_Tuh&LvWU&HP)Nq>u_l{C>C<HYY;<&#`q!dfeHr#r_w*j~>dy!hkT`+O-'
        'RL(V>8I3;s8+A(3>Y%Q%XOPAL}q$?r%HzRfT17h}o;&YzMC;8?}FbqZy<R0C2Cz}5^dUO0p9VgX;Lv%Mkwx)1sPSW_2d#ItJ>IR{'
        'lA`s#)04F9X%-'
        'u1JiV@SCZP`lGB_%)3G^Zkgp<oNLEAtP2Bq@1Hgj`jL>EQw^05U;b#daE36p@N?`w>QfH<uHEm>~jb`aRFWNDKN&TqWJVh^vR`IU'
        'tWOkl}ktq4aKBJiFML~9O)hB@(1*98_|Sqndhx{axiJlrFrzKW#so!Ftb_dbt_zy_Ydyhjp5o>-'
        'sjn#Cp%mB?;gfrZ5zr{)3MgB;MhFYh(ylMI3z{K4NhzNP!$q8II}kMN577J!8<XQQ;^%TW-'
        '?==p^LMTf3FMLvDT^}{a?#=Lt{;>;P*XpEebe@pWNae#8Vv`bLJw7?*zhBP>T8hf9!w#RoIpm_<Y-'
        '^>?Ex@>d`yanV&0{^0gD|{ZO8E@;J}%T9X`_G*JWU%M0MLd-`(haBZ%juB;HrQ6aF-PVjXE%K>c-'
        'HQ4+5Ygm(c_MfpeM+cAp5PB*bQ4*gBr&Q-'
        '!?bNcF^>1Ny^$!JEc~i3;O6c;++$NpsZ+G^i|0?&rusoBWpa0(k!p8B9!BK2AcDWoPHCAieu_aPb{aXu;2xx=y6puffhi3CA5<Sx'
        'H_#=gUJTEE+x6Yizc)tb@ZeGXvQ^$yh)_Fd5lm6jrC96lX|6lPZ+&788`FRJz)xEaJ=jPS<DTtd$uLs<NX^`+-'
        'TiCYEj^3H(V}t)JwoW!Tjf{{`cwf4RO}4hf@BQoZ%zl#IlonQ?Dlyd!?WlX9U9~Zw)BP>_#=qWLT#l)BnRB4H)-'
        '~CqKk%#G54q#}Uf$mSrc^1hs?fpFEO)a#zVn^k*z6lYOHm~p9EZ&gsv+6Tb89yis#-'
        '8xE<{#92xg`!FRw2n>Y+bs%Zhle3Vh&)nz918?Q5_v%<#P9{2AEueKo29%)`BiB%JFjN}!cV__-'
        '^CRspTFjh};H+Mct{yr&kMgUvEY_3%8_Nz3Nt<f5QjfZ)6S{CYpXw?Ng;pI?HlaTbI|u^ze$LsKY^NgR6esV5(6O36&BPRquCs>e'
        '1cRl?NUcaLGi{ujZo3jbEWR$ku<N-'
        'A!yELhx2jh#+5XJTtn!P2IHeSC_YYZG>k^fQ~CYGiX*YK#`vpd%?8B@e>jckv366B3b{n1G}Eb|Wr45VDRI+_~iqi`hs%Y$bg^1v'
        '|6B&)|Q)cezTn5^>J*^a#~!X1<1SvGrf7$y}^<u+IF%yv(i8H60;gVJPqFL%ygJvG)RiJ~KaCVejtu%%W5Mb^X+7C<-e$PCtU<d-'
        'sxPz-O~VL$^|rQr%*Oo@?*yg1oD%g+G7w2iS-7vtGCJ_>``{8fzO^s_Wp~q-'
        '*RQYFJB!a5bthB35C;VZ)YKLx0QRB0G$eeya?LMnhyGG<DsGDG<OrC;?~ghGEyq%eWUFi~d0a#)kR`7pl3aK4raR=g*O6cb-'
        'F}!}oV~V#8^j`6+pMnruvbw7!IpkYL1?)<H*M5=M1zX-'
        'p!&XPfnV`27UBQH(Zs;Qo~>aO#GgY#!|B;e%c<%_SEQhvrw*a#d~JE`_!i<t61qJL_K`BnSUA4ZCxHXKC%9TP7!$R}91MwVHM}N7'
        '~-rs>Bl8-_ook{JXKbw#J{|!Abn%7&gN?Hic|oe_Y#p81>B>)aYlC-'
        '`0a9u?|%hCrZpqXj)iDXh|K;ojL(<>pV9w4fD&?{Pua4C#=Ldv$%5k3IY=|ptRW0X|^IbJO=GK#c=mcc+RKA&L7u5&Y!;{?(ThHb'
        'k^OGTa4zC5{;uv=SU2G=q{`mA){X68Zb|wsGz9FvxNKjFSO?J=p{2V^G|=;n$1pLQC161IH~5FQmS2xjh*~Hc1QmRri$wMbDWHj4'
        'J^~-XN-SZy0OtS49@97lJ9+ZpT2}zg%K6q6NoDo;=E4)a(YKmFk(UR$O4iL^Eew6i&IAq5p~b<cCgP+^6OLY`1AX#$!wMhKF3=oh'
        'H&=WIb4m1MlkujddZ27nN@^^$6;AP^;RG87n^yM_wwib&Ux?<)oEE+={2H;o^K=lKUUF**ziykG_@nLSm>TuSc0IgZYnA&>N5=g_'
        'v`=X&YjCFD=YhlpQK}1ZOo2Qg{F?%+H%iMO>i6ir2pA@+sMcD>BU$gojlsqi4l#Sc&CS-1KlJIgwc5fdEdg-vzO7VF{4~%MpA_sX'
        'RhBzVgDpbMi)^uYC&L!9!)DQ+(^p6tFQhD@(!VAHqLG5HM(PQme0?8U1k0GYBTmceti*6s5;y6{qMhwBw;5KTVy!v8-'
        'V8C5#&}2apCw$r25=LPDmtXReCtbW+17qMd)o`j2Vr%_uv8k>M#BR;@l#aFokkiQ6Y*%QsOTW);X7p{eOXb_X1x0AQ~tzF!0~g)6'
        '-vkFAwe5LY!Uvx#@wSWtYo^t*s3=J5LnXs32{x<!5a-L<)?S3Ls;986^}K!Y*vm!TQb-=dR)MnM>%>&!DP%5-'
        'DXOoW1Ff(xEw&jV~i(U=~rNwM)mXXk6eBPrUZ>!Na(9>n6(baxgX2$FEVrz2WK4vHmApyCqIx_`YqEN7ljYq)lCGY|h_C`92Q+@W'
        'n5pps*PE;n7GqaR!k;*ahtgZ^(C_K<8UWA$tBz^u;GbFIOV%>MdOO-'
        'b?7|l45CN9iz1Z6h8kth7AVNv;$}@D#gi5H*q~Iky7D?OR12%zxvg$vbn>@KmYm9fB2Vq-'
        'c}TQ{x5>MS$x#FwZ+bN#M#z2sK%ASqkrVsXjAg@g)`M+$aBhgn{dQOcBcK6L#VhHf~#k|pzL2jgJuee*%i2YKNKa#c@&Q=A&%lAN'
        'k2ikz>2(~d6Z4Bqk3)=5%rxodoK*fPM*P?+c)`nxh}B?QzHZXyaV%VK1Q5$dvlTBcgOmstPUgau{1Y<ix<w~Qy=*#$}io*R#q`)P'
        'kLkS*hNg8yo9yW-dH<v70YLCVDrcoOrP>YkEjF1&;JN>Z=J<TPaj`Tj(YjQa{2~VjH9q*=b`_^6<qw<H<5km8cIqFU9s`;*t>i8`'
        '44~SLqA5|{Qt}PIc&kNt^D}&_`VW5|4LU|d*}AZs%y<WO};JTabBZ55OU!Xzpr9J(22U(WVqP51xc4WglrC|AByCB+`e>`@Si0Pn'
        'm|Ns8vLRXkT<%3Ov3wt(twPiS>%yDa*T_}G|VBDxVUg^8O>HFqH;^oMjAIcBM;yC`ZsX#tv7LO_b&L{@Ipy$Iy%Ko7&2%uGdY4~!'
        'rVbNXlW4OJI{RwuYUF05bQsW`PYwOe(yP032*DEYgix*=T3N$E$I62C5#-U+f8CDSQk+E);=ukIm`D+<~4noq}R=#zJ{5T*D-'
        'VS5+=x(rpb28r*2SfQ;j)`#a&Tej;}xW^}5&gymj>A>GL-'
        ')`uTn7qaXkHkL{^`Km9i1rB`OArigd8T(y;zSnulLXAGS!YW|!if#)vpdw*xDTX65lDbhrwN$bS?c?eiNIic!Bz_nYDlaIG(ClDM'
        'Qfxzq{WR6-9r<+8ee1OM2hisA3H-'
        'p5UDWvsV5Zb0e4B7cXWHLs_7hs;T;wIU#mb7}guMdI`9K^MkUq<ASqliCu8kxjbSwVrgaP%Pl=`a5pA+NoKm51?A96pE1gJ-'
        'ZrzQ1t%GOWk1V3lmJc=$Y)3IEC6XE3MK!b!Db`>h9P`O$u?AGwO@vo|ml7zxXvb7Zf}SY)w6Hdv-uu%5e##RC^H=^yj<EOm291u7'
        '`F$Gy4-XTJGu=iYBU-'
        '*x%w<=aEc<A3?6KmP*f*<i=hDJdy3wn|vvDBy1FJ_x9c{QfRZq=K8cI`@7s?4oWAlu+G&=?d9G0ewaZ*6O=R2dUwhvLN`nFWTgT5'
        'Ot5h_l`fJ8zo3HE+L5WLzHF=Swjm*C%;ebok2X=C~a^N0hFijP;O7F5}})N^zg(yd~W+e^e_bSm>3MFXP`0g0Y);2hfDL(7VrQO`'
        '}ZU9^*tEAb{8Dg8F-k4O!`}W;3U?MQ=NC@5@C1^ZEqYw!pZXxp7O%@p7St=r(q^E4bA`YI{FTt=IvrR;)R)GmoRtS3l<*#D-'
        '=IuH?o2C^mR-fr8rV3;c~mN>9E6?U&2|>`?%K6-{!_oT|x63hY;|}k4XESTK4htyZ!X<{LVYmhL1n~bNT-'
        'L`}dz!DwRC%uzaY>C<dhcaFCC?NaHa5FN#a2IOwD6G$h~h#e7{GM)GPgQcw@KNW(vtdG8_0nxqiP4e$wih*aVnra1#T4M^;r;`t`'
        'Ie+IE?6Vis4kwQ7yzqkR{qtj48wWq)|4>jfI>VgUg?)zgTB@@cHXk^{G0xybz)FUS$U|8M=gd-'
        'px&Id6NoW2afnJbW=x(wlK2e5VW29^oK!8ea1Co~)zoD-rp5gxwyG8TiPU?G3**mVfQhfZOMcxIkBY3cA)sLpz0==cSC?N!Xvu|W'
        'R6c<>U&A`;;6oPiGQt<7jXd=e|fON(Tqr876&o9Db;GkZ@vy3+HJnV0Ll>UCKV6cqH#&%*vu4HOv}nc{RhF>W?<es}MHo0!8U;}x'
        '-*-_yQM{GiJ$qx@??(VZZ)#3Z9Hs~l#ki7OsP^5;VV)mpve$MMOzsA-lWAT9yr<j)aZg9wrIqi}Q?HRg3FiJz2&_4S-'
        'eq*G1c6`6_$xs|A$UPHz39J=PV5JmZ=_y)y(Wi=k2I*uDZ_#vccuVFbL8VHI9{Nu3Z8v)zRNK_LSWu_;f@%1BU+;spe#6N4Nu0r<'
        'a5s0cQJ;{uYhu6I^tB{bNGd*+^lSeMXO1{59v9dt1Qt5RaMv4RL$t##YN%@2DpWAmHQ>9fr`Zn_af?IbfH+aE%hS}#TmWbmfyl!K'
        '>t`T;Z-R*GL+*+LuZ@&4a%iG&Kke$PX<>sG;J>wql+uncQ-qF6nxF;?t!7XlWg`H{<N0Y+CJ*}R7M#jQAtP>xldi!9itO?SXOjN|'
        'A;lhctSgw@t=RaiU0F9uUD<~`!NtFWBnpbc;uL^mlC8Wqr2n<U`K|(riQ?2$g>BC**w@0qrLe<nV%8kpYFib&g*+OJeDu%POk#W}'
        'tKl;j-'
        'FmjcCN>B<m?uBFSHq}dKE+h2<<%mNUptu)^?EGvr?mvTu*Y;uRm=_iaQ}YEM<WRgwghEtTRHB@CVvhJ_;owzt?>^4w*hRu}nVvgx'
        '{1S?;--'
        'PANO+IHc{FfN_9Jqj)jxM%=0DS}f5bQpJ&9k>WkDs{)>){J9MW<q8VIHQaBn+Lu>BjsrS6opJs?|oy%ggzm>8|1*KbPgsKH$vM^d'
        '!68j)jFqE-'
        'o=1Q^SL>3M3#B2S<3aeWvXHg;;9D7%dT?CNzfM=hYk$4?$KHE)pMgCKUo58vgt<67v7B@G!#Ch)Al<vM7&))=6;q&@SXA`=P8L3D'
        '5oeH*qu~1)-#CzxmQ@xE`O0)&(16Yd{Ots-brupgS=EDZaN6`TAb0-HE^)VZVGQ6q)C*qJMA*tM)Av7v-'
        'Vw&>6I!yN=o0A%xFS43QmH$S#wlH%BhqhWM3zXn*xEVNE&tDD!#ZD#CGwx04rE$%hsDPNOy;5R1es^Arp7r@Z+%GLbEo$0zt0(xh'
        'i$<ls5dv1B9CM2jb`BW>S76cQiJ9;f>boyY2ltIlly5bnawn-}RNe~_7(c~r00|M5?%x7g7UpZCe(9yT}*R99EKTEwkT)z-'
        'ttdiv~~*=)w2_-Bl8-'
        'y~az;xjOqQ^C*uvvbeZWR=2)@@9N=4s2A1IjBBkuMG<cMX|OYsjYG((EW#Ze;3Q@5E9wRz*sgG^kq1BU=LoV-'
        '+RBN5ih;97td1;J9j?-ZyY>`+RzYK8wIfS=^#i=MCPvjkX*O{+4-Aj5jJisWEX#xaFw)*UntynW6?nz-noZzF!TTOH%MD%VwJdko'
        'w&k6+`{l)B>cPf9L5~^KI8ti!(M10-dD#a@-'
        '~_$zn`b?WhK2jcK0DT(o4(M6{yMQSII7O<o9b71KQUPqo%M34fXYC`@wEF&fjr##l_?Lt!o*N^n0E?b?Q|7WA8by`cB^MZD_s7=F'
        '%qSrnu^g3K*#F6C`Hxe9qRi_;oFIKBdwI9{<wdNUSw<U{N-'
        'Jiu`Ic<dh?{ScHJ$R`h1GnoLLb(n3PH;udlBi5vIu@89?;CS`>EU@GkDXl(VwfYZmqHC6<9rx2$Izm!f5zV+&laP!IqsKi2W<3q3'
        'y>fxH7z@~K)F=x&rfw-lCcvq*<5+AtWu-o{du2QOtOkO^4+>OTI-B79nPLT$>ipj$lVazST_yu3W`U2+3-'
        '>rnV<=ADkzp)<{hBf`YNV;Ee`!0rqW3hPXGVl9V!hdf6Sxn_u@HSS~2++6Z1mVtnpR^I>7wg%p$l7-'
        'VetY&|^3WyDoRo>X5fLp^6@KhJJpY4Bmo7cnnSI#VdrEQfDN}b3I|s5`C+=`9%`c!!E<;BKaY?I|pY>t;tn+;RF<st5xweV#FR#k'
        '_pw`czw7MB}NqLCLtw*3phqQzoo`W2uMb{{H4!-^-'
        '_U?NV1EMIvm<)$5o^X$Yy)O|CeG=@N2skDxsh;YGPed%r`^J!*n?rcd!o9J`uVFa|f7a*kX%ixS-'
        '*ISf2P2hogK}*HlBq?^a&A<HM`6zUK349AW1jMI?Io(0j(Bv9>4rZ{-giA%6PGN|eKS-Wh+p4FH5u^{9pi*^?QLI7dELXpG15N7J'
        'Ii#KkC4rJ4g9&M)xLrB+Dm*~EYM@DPFp%h`I+os+I`G57ZQW;sNjyjdFGi<^a}+4T^<_qA8P-'
        'Y?{q|`@&A`KI5_xaFE6j~M}1#YTKBSJbqy=CGcL2LhqrS>b0gGwrNsSe*c!U{bBSg91z=gw1xaiM`U<Krt{H?zZHAhBwvKAY*4%R'
        'JrP}C^{^*a<#b!H5x3Y88w5I1_ahhtk(Hz)&qOhr>qc;g#I%b1pvPBYX>PT!D^T-'
        'Bj#1~hiuxA(nkx^Kh9fx~$0Z!JRULbpHEulCt0N0;;9u*;Rh;Nfau;4(NM1iV{H(|RUiDlm~tlf)7YhXAAPh2EF_26wGeqW?`m?x'
        '~~3Hw=!12O3&3*&aunc4$q&~o82R*27e8xg)%stZh4Ne4O|813qUf%3!B+3T>J^5lkvGjtG7&7QyGHV4Hz>+<s!Q}grxH-'
        '8RA|A^X+n}Jxqav!5UL1qn>_<2Kr|GVFMME5*pQgk;k-#1F-'
        'oQ>?jx!kB1)T57`$E~FsF7p31ft2)RG;z8DwLuY>B^^2_)49#vgB&+B%}J_j-NTusC=ZOl&C6F1?sJzv=apNm!ctu)3L@`et3L^A'
        'ed*X(9wyGPU~Rk^8^lALJ^?O$3T#@k$8Z70j7p?5h)_9bMmTByb$$(No}Vvadn{JRM{wumT^I;WfwZg{Wt3-'
        '1!V|FI6GFI0VVV4Y{Z2UgL*t<Hx`jnnTd`cqYAV8>)x?Vof6BqFr2kp1wMsQs$L?cLpP)Q^!kgDVjC<w}oX2!l9-'
        'O3mI<NUr{E+?5T<3Gc0_Alp@z5gWfS!a*ZeV>AYO8fWBb8Rdb<{ti#eVgUYw6NW=iIeB>mx$p-|x(=?D&3ZX682+W~N-'
        'm0fVc@Q+Hv@wuQz9fs38X3T$r?9pgpykdmI6C~rbpKqy=~Bj%NQjMTJ36p@T;=T4z5Aq}$BeAFeU;hWEX4H@hlF3JIZCQ(Y9)Y+7'
        'W&52s7`<=WFcM^B6Ps=C{qT%d|gM(sWOG`E$FG9Db8EK?<%k-'
        'm2N+O<GS>V^;oorpjv5t<sJcPWo3!9nc(3Vue5|@ot(niboBC$d?Sn~_VQa~(pw;y2s$Ys7pTHyWPgZ~m8V@J=Sh48nY@Wh4aRnn'
        '|SDHe`<`bAdal<|WXur@Y=X_W#!R8y~zmgW8ZEOE~HTRi?2!e1lqg3h@mpIl%1$G2z9?}s&QUL~7dx@lkcet_Y)v^)IygZ%uS-qD'
        '<)!NC!8mRXdQmU1>ej{%F;#m&5gq`b-'
        'U2DpWUKh?C#lsrsVG@~gp0f{$#Ac#)fx_jol>DU`@X1%fNl~bquuYMyhFtl4+RDqCVr(F&Hk?=cq0yFhuiUG<6R4<gqXTvgFij}c'
        'SIGtOpn@Mr7i1l8oUnvG0ba4HNu<2sqAR7n-'
        '<;bD>xl%s_T}w0Nf;qkq?PTkUD~q^y=m2`D=5YkXV3G9b(mlfeE*&=>V)<4m*6znZb@>*iC<iPNzgSK(PPxk4VTIzsc=#-'
        'uU)#(3KGUF`2Tzb)u2XI%d(iV1nWn!_wH<xa9^YW%C|2v<Anu~Nj&iw$@LxQ6otp}bgk0QNwu8G-'
        'q5WUOsafF@UUycOF5SlbWgpIY)gPlNxwVgN*TT#Wr%#{$cx`R%pj0YFPfw3)r>``i)ooM+N5!nxwS#Mr!_}xnM|?VeUWaQ34!IBQ'
        '+3ikCi0i!<7WDUzdDeh_2kpH#g|~v&q~#UvtA`IG=Hxk4-'
        '}Xln)dr4sPd#9!+$}7O#pXydmQ7`FZd$QA*2w!m^L+>9WM@CKK?>D<6c45%B&WtBhhj}UFp4pWgzq`?Yb-'
        '1mw=^K))z{$)P9n|^$13^#(yb88=9XeMAp`5ak<eW8C7j8J8J8dO!tCC&d~c2QghmdZgKF<FtP!sLRP$=7rkx{QI>CBA#P3tPPhw'
        'sy!C0ph{ku=2kMeHz882j9x(*p>{Ec%yn7HEWGRMTh7!unkF&O@2u(<rJ*(ZEqH8c?x`u&`D5UgJJT>Yd~jnOHuJoeO+j}2rOzU;'
        '{Z{@-'
        'Y8Z%0#O6W`QeeFy$L71i}?ovHcpE7ineLKPMXH+HU{Uiw}C_Rs(1D$B`3NpN)U|0(K9pQ6g{s56yGQk8F+PpQg>`~&%vRAnk3G*g'
        'wDOv*U!qoblY3M#TS4Wn$$zKE>K(rn$$(x5DjC<=_IC=4=!FtQ^8vNq5g&C(0q@130Y7-'
        'v4*dat_a*Uj(z?)jZ_?|b*2K79C3Z#sMax?I<?jpiq?XzFo~y7x)F0nan?@e?uYxS5Anx*BrO8`(ch>+fNuOH0iu)q--'
        '^hqAEs6LWT?5S!zS`)Dz-'
        'U?T=1kG4@Q^73=h{B{K$y+c?Tcr8EM<y@QR58g!nwFvZuM8lO<NKcjnYfL8A8XjV$Km%uVHfB{fF)WS2F{kGvRG8CMV=?$T?Bt)R'
        '^FbJ)N87j%fnmnJkMA#*S7U8>2#e&bS$YN2`x!h_M)B{dF@62uBy--UHffgPuSmdHLK^17V_}a<#B^kuZG}2(Jt7vy)NIcpHMjog'
        'X)*oZ|HbzK;R`Oa?dWuBZnrry9r8G{PLny_Hz?XHR*$$lu0%2Ik=D;19H_q^ye+Na{A56ws=9}9>YawPEHPOXCo03jc4AJRl=p8P'
        '>FN37N=sXvv+<z^O>M%{j6B>kG@>RogV^=J+uns2d4<gVNAfxm=ovwEOblioX9IJUa7}38p3pG%TG*!au)eJ%AF1W|@31C|Z_6>$'
        'qd|eL0*_ZW(bD-E3q$?#J)Pc76W+h-#mysM!<Akn$KOu=w_VSKow47F%Y`vMSFWj6-'
        '(XB%S7F=Z!eUN2y_f=H=K?W!`idO?H)%I9N-'
        'no{_rfwUhULS4FsUmr)czRVCojUIOhWgCVASa=(Wpu#rzB#5x_>G%3C6ZgEXQXE8;Uqs!c?LuELL1s5CdflI(+;vLN8%#ZF5YMv$'
        'w;OVO6MvpJ4ohUZWYdzMGNb?%mCOk9%oV95NWvZ^tGawLW+%=}+%~<_<<G8_=V>;|&Q4!YRLVKEL_olRf_a{_;H-'
        '3)|*DTN@sDytPf(sA&@QDXAzgDMVjEDe-%W?WQ(7&AJ75XTP+j6h^D>BmV3OY>;bq-'
        'fG~Qti%qRdqM{{ao8CvV?8cmD~D@@K6$zvgO7_))%*w@HYcKUi_!mrzs<cVr;Iix7VQ^;;Jr}-Yg`uW5)SdyL8=_slJhW3FTCa-h'
        'GpjZVooU*)Wn<d?>Xy_S3Z~I`a4=sg7?1k#eKxLT#vb9tX;&SEjoreDGWC9y*W4roo6m!iM7{A-'
        'MMr{iM8+qET`nb%y^rXaiU3~A_lRrvQMllV<Chm5}O;CW)50IReU|cYvE@MhPr)i6*XRuV_THQvjuu<765T=U=$0_dOu4J3^~5V{'
        'C7O;_V%hPF;@S;8yysa1BVXQ{yeVz@rUQe-'
        'nF*-I_p|QcSWNh(hDyXS3;efgq&z;+_Ie*zQP#$b=fr)K))>QKbUywGOAO<Ak5s6`@qgb1${2tL?vs02A*-opM2zzIjM-gO^XM*B'
        '-D1j#3PdvC;a@8o0^9H-X56VP9mKi&zh7+4U{eGPpKBz6LPV|+B_U|4GZ+Z>-0*N^PyN}+h(q}96ycz(-'
        '&b1jmIp#rjeM;W!{33HFhyF6=R*9c=F9fY$)QXaUx;nbsXW0VQ>_+lLD&=SuiGM!_4;<B4SvNV_^$ZvBkj3+?Q}L5tp@y1fD0r`d'
        'xx(r5CUe6Lm^j)cEccqbTgI%OXhoO3b%)NrOzk*T$us6gvhmRr|pEy5g?bl$9^;-'
        'M5#d3u(>2k3Z;FvdZt4^@b7X4RGr22u|HyfEdgYv($h9D2^S+R7JgfPiV?{f0V>0!a)uxOGrf|YoDpV8O{l{=$g`cU6agzsf}p`#'
        '@)LkWAJNpj+H>26@>?*(`cAqLt4fS=u7fod^dvDoE$XxUWRy64XZRhM=Y%LV$K@{c*A-'
        '*c;=EkW+Q7&dVr09NL1`Ugo#s^V5Y{I&*tZRL+KId(@q9rxv?1!b8ljj9AyoSmE*q|6odDH-=Xd7IoSC5r2-'
        'w6^UJXimjS!YDjMrr1hX_x$+%k-'
        'QX^JM#$Aekcs$HMH!1&<;^P`tSC)6V$1BI*3(Go28d{`1tM}X~DowGs_M%T+?HRgzUkEyNRy=s{;6Fdwv%5Eev>%V8p{DOYz3QoK'
        '#*U^|aB6DdX8avm34;ePmerzK8HwvBPNOg&3<EhuxRsKO?=@OHRafJiz5l_F6*X`zJ|V|cun%ax?ul{_rnSI(_K9(|$mW%5fooI^'
        'FKfYSe<4y-3N+3bQAGdIP*w~`&-mVN#jQ(zScpl-'
        'X3A}>lXtAtqucZVv(eOHC(mIkAo>^mZ=${_{^9_0UWs1v#4Pi6o!ZAlPFcMgjp2u_s6TTaTfuSE`qZS1zlr&+J$wY?m&0HWrLLs@'
        'T$9F>LRDUyp%rF*{qDH7A__Lvf-UB{Ny(VAS;C|vxk)-FCcfW(TeW5~{TzRp`-Sn2=R$p9;s2!hn!2j0u2)r!7}Ynqi&(cl-'
        '?uOQli$j8|I2evi+1~`#u|eO+6K{CS|hp{Z#Qd&r=kunHV?H98rtEmxreFS^rxCil*A=qi5xpxZ9qpsxsY|?3LKN~+SlJ1DzIt*#'
        'UnP~){JdWHnw}Fh{J-O^*}Ah-'
        '!V)cnytccYZ9&oUP0;PERrkl;#uZR>f0_1RB6!_9s}2nLfE8n2;#6o{xK7a=2O11XSMq8&MU4^+thq@3?uYdw|KPC%bKP6uCqZ{&'
        'MQJqlnR4B0oamsKDFZ(<5_d;B!0LUDC-_mfW${pqKz0hsAs0b6ISQT>)PLE=7}4O?|f(!udRTcb=njr)#W&uk654O^MCE#TmSr-y'
        'dHzF!?r!Qh|1K=xt5_Wc@Lm_y2@wL8n=Vh_2QBJUoO2f{`$<p2i~9izVmChzFu&ZRSB+A<}tmmS92Fz<QosMbCFY>e9gnxgz841_'
        '8xRs6_}xymgbM=?mrQq<f)N*IZ%2q{!^FfsS?iD(mk)AHMRHtZEI=p3;T3)k$vd4(><Cm?o5=zNw0?Y6?od1h$4M8YNr<vos@<pt'
        'qz`^ZWM<~I)@yWUI2SqKGxYBnZ@Whdl}PyA+SqxRrFT#{t7%gb_#7g-'
        'r9c{JLDFN<a>!xcj^t49Xg5)#>sRw91eP@cApDqJ9824&_t{SL_y*i3o)CINW{C`qO4iqFB7G@5_?RB_~ufm(9XWINZzutwn+SC<'
        '~7VbT0;0e>_;IXA!$j<2yFHZ3EM9Ry>ry=dDkN2<^6A&|J`>CWu}%+<SMV@%On4blh&yGuwL<p_|I20UIcU8QC#J97V9A}_eV4H5'
        'W0Uq-e%E9Y3kr8sfMeh23y5dK!pJ>VpH&(wZZcE6+(`lfak@4(4L-$^CynC<(Jlc`S*W({uTMH_rQSzSs#{2wv6jWEw7Sb?#mW-C'
        'QINLDTXks!`KgZp>2PL{2%&|7NVrK`Vqxp!Kmc_j%*F=$+xgh{&8oPpyy%;`h6~AleJUI|26i5b@EZ;`OA28!UqnXue1IxUr)fbB'
        'L~q#&FPTz3Ty5db*Jvo*RX{W4{5&TN~CBHh!kfcQ<sPJ4F~po{L!8t6SLLs=nTB{xg<P3=ZCSNNc7QDn}f;yypD+;#Y~K?fz+k!Q'
        '~w7ziz-('
    ),
    'kurumi': (
        'c-qXp1$b3w7Bvj*Ogo(_?(SM)+RjXc7HN?JZ7JF!E$$XPAxMY-ad%IMyUUHc-nhHF%f08UZ@=dzkW$*2|M|XuD9`gg=Mr*l?Y-'
        'At>y^W(QUBc^0HbBsn5jNGmuq`8j`A=($^~5Chh+<w<D>W9#Rn@^(s&oE==zTpEAZjUmBRQ3{r&xw?_t%u@8jJi%lXwGeZ<Sl9gO'
        'd94Bqte%fidPG<x*N_i}z&Boh4v5WV-qw)Gv8$4%g8OrF9on!5n2=yl#(z8vo^U5=GYmSM%>rNUUgXo)c1TecK4rcQ;M<`qC}4a6'
        'IOPqjy1nltKColu(Yh2+dY1Z0Wel#>YaoHUq-Q+eOqcurgz;)n+4_l7@*@EJyp8a?Vy^2gbE$II-R7-'
        'VoKOYJD2woB5leF8hy{1ZzTFCpxg<NamJ@BxkYmk(c;KN;^WW7icF1Hx_oV(j_$YdG1cT^Rk6ECwvb&d$y+55Hfu??d$u-'
        '+LcZCQOpfnLd-SUnzS&VgD@d%N8!C>tZaPzX0zqS&RUktMFAif;iO!sCSUVK$I4cW(TCwNVWl&>WJ2KH{@sf!#^hm7CFhVFUdn#Q'
        'DRp?d8i7Y`nK#-'
        'j2;C=#h3mJ_yeOxD~?iRIK3Kfb33{9&X0h`&r;vZdoZ8A_XmW{$|Xx_EXE2pC?*0<gtzSH%Y?!3dw<yqZo#bi{O2F9g0toQOMiKp'
        'zTyrU_Ncf#wW_b+=&gI#E2dAH&d;7cgMW|3m1^qUWwN{<iTm(i?>BwobSPaq1hfUBH_-'
        'w~wzu&3)<J|T>_Vy46|~1#0@==xCfNWf^f<)|9L1$N-3PweQJi^x7JMrU5nmQpT2kV7k-'
        'qcGvfO)`7ccUU;!rL$bO*j0|L{zm^wus;s`U$hV9mcVXZ|9rSh^I;7B3QVQNU>NV$7a41Jfo>#*E2Rg~to$%)`<Ji&#DI^JdJE{;'
        '+iu>I+=<{Ef<>DAW0-'
        'Ra#V?X=N35{rn52yfX$%7cIp<h`UxUUHXJ`WUs#%OBO5?#!?!~DF*Xr&cQvo!?1sN4)NAE(VJibKF<|dE^6?&z8&s2b|T;32q<#L'
        'K#C0{#7)vv;;A%SNHZQooDsm=WhHU;CHV*_FNP>d<b)Q-8Goi2VCZw?B$ynkQ#}IQ-'
        'z`nNx{qJDfN)*1gzzF<2=`@#{|Xw5=Pkh0iIXsS`~>2X@t8ta7LU0zX0p2A=FXbSU%T*gaYRLGm|0mdoU;?qTIes?zV>5&`ji=1_'
        '1-'
        'FhyH+fb@y(Kji?DbE?u>Jm(a%_17tNiAd9!9yoM(Yzi;tHs!I@p_5NLTDH4$1UHaQN*%R3P7q5+h6Vu1Kal4cJ{y1j5^acCl5a?g'
        'z5tP8RvK4nD+7e`fgmAI@F@(=h^aFIx)_!o99biIGA@9uu!(LV0lx2rLOzB9vVF~wl%&|vwxlrWk(c`~L?nuO_-r_gmWrcRiMSyQ'
        'JAdAoAy3Yevcp<%2m-SP3eyxhSZ_~!@j33c-RvZs8%lzw;7!i88gZ$6gLYc3s%!;<+6F=gBYis>xs^Q=e9`ovO-'
        '3&odu@(g_a*}q|>cofx!`w*nC2g#nAKt9z$D&>CqPz-1w-'
        '3~qJt_aACfOUSB)T5{nLD|X8^<szbMi2GnKSwVRdgd#Yj<<54yql|0`bD~m^v6QNhvB}Mu1gjz8scW+CBkx;i)K!lCScDvY5vUFS'
        'T=tF|J~}(xR2&DY!?z{^8~CJhKy%cERy9uiwDd1MRVs1b;a;ykA-+rjj_kWb;1UF-}jcSVEqP5<}Jny;-'
        '~c=E{D_EP4K&U05#DT;IbbJxzA-'
        'd2yqys!3$R>1g1yACO4CF&Pj)Nenx*~rtKc~{Zmp>{`zO(p|WhtgXxdXkYw1)Ss&TLPnj_r%c=h^Ua&yGi;dwJtX#ZI;0YFoSyQK'
        'h>6*FIXJF~Pd4$hg(y64AR#2a2`A(QGTe#%O^Op|s4da@{q($dUpGC2pf{9}%U<SpL)q&9G7cUWFHr$toW5Id{(@zU1FJ{b|g`NL'
        'e3CBD1xeL6h2T%=A3>f|#!#<T=?J!8a*)=;3_iZht-q{(%jmgz{aTY87EL=qS&uZZ1v}nTz(MtRIp8MZn_di!jXUv{Q-'
        '<j~5zvu~OY_NXJ`sfPk6N@R=7tEfE`NY=?XU`epc-'
        'A*$IW5Co_WTv}Jb_E7Rwj;{NE|<hc!qh675E3$+)Dc0nNy}>BGuN^Nz*ZJ=3L?T*=s$0e_2mjxkTm@X4894dwVRr4en7dARbD#lH'
        'o7Zft|obJoSTqu{$&qB4A*w!$nt@!z(qpx~IhIBiZ-'
        '=Q)tuC%%!BJx^0NiI@K9|bsLt>ohw<gkow|+1;4_78T;8H#u1BTabTQI*fIVdzA~O#NPTqaP#k7cJx!S~1=Ge)#)t1N$MsV`A(J#'
        'r7vVIRX@?flnNg1S;b(RS7Aj|PV(&Nj_o{a>Wzq~x98dg4{68E=_8!Cauxj~AOd}3lvS>Ei(_Fx1vR-T}a1q0wODCT|e@BWrTC%-'
        'y($xizU39s?nrZ}#!~0NU_{ne%zUTn#*dg;~MGe0Hj<%GK)!hFL;WbIRbm0Q&5{kjFR$01W!B7kqJ<UnFvN~8wys()1>U83zF=NJ'
        'J3USLK;`p`y`~a5@?SPMkBHB`@KNfodnWPz0jL;dSgDhVibfr2_FLjfR0!K8(=^@Nq5pq9oqd3pUB#Pa9dJp!#tnQW)uPvv+Jl*T'
        'BzbR-|RCozB!2AF&^Z;A(&eo8SPDQdA(!{~oZJ>#yL@SAFMHNJ8A!5MzuM~jM!}9|#)*lb~C*aLAUmf#(-'
        '*3dsX|st7W(#@E`X=j{!-'
        'HuUc4hdpJ}~yJad`dJH!x}3SnSyRB?3+FBHl|I<*|f$xi{fTypTq{GTxN1H${U;7b$M)=p`=;ss%~1E&5`NQ0#IKA~Qv_#8G@=jS'
        'y;i7v~OqN7ygK_=!{Lb1>f^s|QvGtRKytF%30wHsHk$<c)0w-eE(UW+M!yk&tEz*9c$SGPr?^!Z4{*VG-goJ#Ak4lhnYo9tCXy-'
        '`~A)Ea4yTuE30GGx#O*WxA1Z3L8rZ`#Gc+Cybp$yz(AwwG?2ZdK%(DeKe=KQtxv_evlcu3Zl`OLcK8FLhwp`ai+-'
        'h(L$Q1HU{bEd@B7s$r=sOW(YRFgU1@T;cKRbFl!a0yJ?~&hVr-'
        '21*IZ=ocehOCQcwPIBmL6ldQg2KX~i)w{Yje&qACfNfv~?%?SLhg=>GJ8F^=G+;^~qpNk?wi!wN`ylhk!xbGSDCyD{9#bG|8$A66'
        'xhZk(x^&@6ZoXD}hxme)zS(r?@xN5~x+&sPq^+}9ZT*#L?p)<||)gd}achx{^f;0J2>Whi`;FAr}mu!wSA0x!O>k%(l3*6ilZGy5'
        'OJ$M-2g@>*@vVC;W9%Vv0p76>g>?x-'
        'u6ekeBqu2?d_V@Aehbu6Zw672Y%KusPc^1u^jg}Ng@EO+NlFT4Yu@qv<rCQRk7GlpO8=*1N4G#=7P@HVU*%cP@;khAIXg3(c<_7)'
        '@JoHo-Ill~~u2lE*>{_zoU4FrwIsBrzb1{xI$MX5}5oq%Ob&;0H_arZx?TX$+YYb41RrqKk$4eE(#On~-'
        'q9;lh12G1WChHTnnn?A~$6%st{-!lT4-H{@C<)br*i{9U{_5z6wM1W{CEDmY`EF{+bXG-'
        '@{XIlmC?MMECUSh#5NvY~n?L`Q@_vj^11t`Id+kjaDPJNjM4u(o8v|m}p_z^X{(Ops&<nUEb0EhWk=|AawUb9$fxq-'
        '|aXtzQgU<`~Pg?NL!9%jok=2-YW7E!km_1>VlzD>5q!0i7(Mn{wYf-OsLU*(=;w|rx_VB>~`JKKvW0ZI(A>Qr*af>au1Y=Zs+$L@'
        '}rg&(gz(*TBvBdxB78E-ZB)V&(L}Z8ja2qrf#3Lor2L)-'
        'd@US*OVSqlm;tkPDuPKQ)L4T|PdZG={9IAu*5G@pinBd}(U3lxAG1LR*V)FQj`0S$(Fqr2;*n6P0Fb184!RRPYqR;0l#DGgRC$6L'
        'Tr<=f1_a+*WG<oOjR4z0xu@%*h3rCSJebJg!HkU7Gg1>1QDJRY*{YQO{n?`zY?WZ51Ak+Z$eh<+dVF(Fn#~6z{kfb^Z`P>nqi&#r'
        '}l=<mV?%SZk;W|1*+NcRLMmcdzPds6nYK0Up1Grf0!P&+b>9IlRX)XcUD}kO`psNbf=5jO^rXwproA5V8U4RDKM0)6oF-BXIKJgL'
        'pQwGJc%oTcyXYt10-=tnN6K}lv7D8+vQm?l`b9M;2#4hMAOQ4s`g+%-qec2x9$?~Kc@j$GrGLoEbAUEGn`naS76-'
        '7Z8{|q(obgia$hT`Ep?F(njz}(sM_*Dz%qb{2C9My4#18K<+!Z^bgF_ixTUlacI0qO`hy+OUt3QeAhD0RF-Tw;pKKy@@knW7@p2)'
        'Qxts4mGtYh?lYn#zHW8lbrp(#B#)8j2uoC<aH5(OrwOoD_uHt0CJ{9Vw0~2(!6^P}}>6eXNEow+CqUe*{#zz)bBt#o#TxNm_LOj<'
        '2Z?y9-<>O|v8&V1+)hGvV(@d2frZl0@{>WTP$97w&qO(IPhGta5Xy4}=v0mtL3Y(HFOFGdwTRm}0ZT;-'
        '^jA{OL2Lv!~5OnALss#8B-'
        'fSRu>lK8ie4sV7=M?4*W#4^7H<GvqqoMcU)L)aUe3tbY=GydKK^AEG$I4k0cUsK|}SU|R*yNx9xyF5oU9thuI=-'
        'wq)L4X7(fL>2K|W0V2K(gNMYNflHNxt<RZ@1%rCD+TmtJ3#aHArdezQ7@i`$|&mXS>(r(EvfIaK1{Kox*JR~Mqi#U+G>ixH)SE%`'
        'W`9+?jtxSigV7-l=M}3d@;O+_afH_So|wp?`d1@S&!G=8Y{hb`Iw*&8$z@(5Nn7|ktsq=?-1V*M-wg)<gJitj$|8ow1jG-*-'
        'HVHuD6Jz4N#C2it4g_v{n}oztn>xu3@<@ZTv0fJjG*pu)j+iizrq#Xf8@b3B7lwj|QrOsjoBsNoVs6PN)sng}>=F6vdj6KHUZepM'
        '}~b@Fnil=Nac)Q9W7<8c0GlI+#K+$ngQ!T88{c8^l{*Lw=r%)T*=qg~fh4Bm3VA!GF{!q5qVa%7rPfe;*&M*(`0z@<y7iGBRCM(H'
        '&_>e$s+CM<0oHs-#!+P)a<|A<{vy+dXtdYr^5~NjRB2M0I(xz$0j5`CcL5IgITeji>k*gYT?DT1*%c-'
        '5!yTkZILK7ZucnYLcck6}%f8xo&q*7HN!6KY9;q{=G`jK~mx%E}iNB;TTvEf0|L>GDJ^-AA0h95M+1-'
        'ZQ0IJyW%2*=S0O)|NYCT7o<anxPNpLVy2dAo~*d=>2hdWTXD#7rO#}QsvvD7+ucKs(_OSj=%6)R3nhLJ5NB}<jloLDcDjcMPfJ9F'
        '_@kjXhgwLjfH}jFYb^PXxIc?O>j&tpMrw30qMaY0i9A?yxDFb_^vOHlN2#wW@u4YsE<3?f4@8mg@OmiBt>*hvf6BC>-u-aM3&`-'
        '74bsZw5s>FVn)VJF;~w)tl|^vQjO|9B^PCqoH#hvA=@nti^6%`x^<VZNK0Tc83{pl@um(!Vw-$%nqBzzW>0utI%8UYEmx^FVV-'
        '!W&A<V-Zoeh-h{q=&LVVLtza4r7-'
        'gg<*8KlD5ngW8N>!rB0XaYpEfG9(SEi#!h%v`|bq@^z9#bM%u=<ufgzd|@Y)&;3Mw*aIcbilliB1^$-`UQ8AP33)$c*^r-'
        'jh&<9l#dZ0dZFUCVQsJ>{WFP#W;y<)LoGLQ=N4DIy!8?zXP?6%vx5rt**IE~;@gW%KsuegH>`K~&YnS0IA<ZahDi!+bV11!1=l@%'
        '*hw^<S|AS&TJa~$Mq`3+;k;Er)%)c=XF(p4>gbIHR)KL!@Aa5m!GZj2mPqYD4Pw&J4dEu78M`#MsAReOrOT5W?fZ&JOmGn__j3MI'
        '8uaPbamN=J{A+;dn_NW)MPBuLMQy;2wSbTLmukYc+<wrh7sEZ-'
        'Gnn<_wH42)A;lU9%a7-&U$#mnBeEn~6e}-#DV*li4!}!ztupUw+4o7FCK9FEWbzlsR{6s(XqXzOL?c_b!eh5B+dUKjN!XBPPk-Hk'
        'CaR#XIQU*_bfZ@*u!(NiY9-'
        '9kwAu_p6G1ZZJ6^Id%6X6T&c$snW|9bz>aQ=77f4d~`_y&nxkT>ae6TUo|K2ld5X+?%v>3_{5zl;5d-2SgeOBp(ANuz{Xl8-'
        'YN=8pITL#hW;3^IM{r-}-'
        '<+vttd6|`rr<8_2RI!!vs9916V5eaL?`3!URm|gp+hS*$qtj%3?geY^d`Qfn5jLG}^OHbEnUj+U*^U+f4BReE%*-'
        '@zR*Wl|5;sswSX`){Ge~JCb@dR7OThERW*fTCeM<sGoBjILr7dhmMQ=OF28cbf7{4t*_+Y8i5HBjVu164lcRl>F5DgTq8f$F{Pp`'
        'YqyU<miYk@%-ulDtquxvK(SmF>+NrKMD(#bU<D{W|~i{Qr6WQk}C$BysWn2-'
        'J|H^3M?ZDbq6lFL3`2$2XPHDE|!yJ>h?*Ln;3oO2zQBH9<v$A*w`%2sKkglHqxD29g&{mhn1A*9yYB!sQ116n3J~UlZ+t4=6Tzl='
        'l{bFJ^VX2E(7Ho?IQQg=~jg=uUIsEVDCEQxmxUMeG?8Da!VxwD~Ds(Y|;T`66p+p1UU5CieX+{-'
        '5Rj^Li{AWqB`fe~WDJBWr~90OpwoTVSB6ijn{=4CdG)!ci5zY9~-'
        '=aSmJp`K=UdVXmz!QVXH?_95F^5&bb*LLcUnEYMH=VHkgb|B1&sVvG@Qah>{x31^*|zy}pXfA=ErcOIJe&vd!J)=ch@v?tDt&-'
        'XXwC2i$`Z+(_K7#B&0fBsDF{yM*Z%PGG%SZ{cKd`g6VFKsSHPjeZ>(QarI=^@Wo9RW5fa8x;sWc9;n57UroOX8zayBi2lIR=jWR<'
        'pkvX`><hsRsJ!+8M1!F)$JIRJ_?O>g#&a;QUww6+~LRh`G37{ht(Lw&=0KQBIO%iJ~xD9vxLrbPYdJmoz?q?%>H_accVS@c+Y}+%'
        'PnTAG6o$twUa{8;ac(Q0%9MK=S7<+BcA`a|Dg9H;9L<&=sT#5BdG*BhA!G95pzMf3g{RqsX`0$kETpGo)J}$y^bL)R2mE!eE$|Xe'
        '_LYJHHtG+Z&wc2WVaHXr~^Q8*Ia)yB=J9(XTNYfeHUBpEZQ}A7R??bnwJ&81fB*&ioI*FFdC~rb#6obqKY3hzk4jsQ0^zSXXuUo8'
        '3VXaZ#nkc?^U<gs=QQ)cQO?cj!aHnmC{Q@&MIGf0Qn=G!LOmq(d6W3S!$^=nHwom5cqLpBNJZ82|kR&4s?i76Ia{Zim)6%Of|?Mv'
        'AU_!l~%_`S`>mJ)>(H{xgnT9ld628G0M?kRb9A=0f@Z0)OGTOcS+L(8C-'
        'g+uuQppAzbQZllmo6CPHoNY+1#D#QH<QrLkkThgT>b@Va6K=}7l{`U~~WIWuDMo%Rm+Yb4U={0;+_|7y(m?cEC0ls5K&d2|6@gFr'
        'R-u_NdrO`1I_?b&dct6E|WF9`R4t|d_p2d%}Ji4pUQC$EZS6kGTWl{`FWik0Z?iu-'
        'a)_d6e5P9&N7$4NSE21qz2lau<s0(<2AUkzL>zzUB{hf%?xrjcI2Kr(R1<k{HZ&!>SG9T<ih3!=!#}-A-'
        'cTwYhpY;vyacX#9NsZSF(LlrRCvsGftFStcd{2ET*HR_ZAJ4&`|GixQ9o+f4B0*20zX{nXQP6sL54EM~q;E;vP@hM8)$^Y({H%Cr'
        '4E1A{6J51Pj0}S3`L(E{d~fwoL~DpL=^9hSIjbY^)?S3E971Q9Ci)3~L3bvZq9;}#xsMK@SpS5uj#1{Ogkp*Tk`1K684(C5h(9=#'
        '|1Sjp*dUEH88%n@^Ig@sK7pg3!F2@h{I`8m;CjM~>#T;ay8~1e70_5t-eRCen8zqji$Oth1Zk<V--'
        '#bRpXI!89jYVx`vCO;6UFne{bemgm$so$`v5vT6i826B188W+%IoOQ;-'
        '%0;$_;WKiL$$aR$iK*pK{&2OuRMUE`yMVi(H)WIbs@svm4J6Yh?FAw76_{W1NW5R(h_V!J!&D9hr}QvNGF$@<^#_RHsThs?vKCxk'
        '=g_B9x5KR|B_>$?Rgiu4pXh~;rjezGusCn0{4vUxnpacQ0G@4}$RLf#MK&mNN&N(^>I(Al*JzP1C-'
        'r#2!|?rW5ppF_3zNrYbCjvB8=guS`24~Wgx^(Po3U+Vy}mG_`OQWH%9>L_zn74p9<*$MWkkx@`2E`9;$mt<>TqQCfC-gHYeyUsUc'
        '$4k*xE$ab<{XlIVVOb{d1y2~Up9}G5EctDn4DnPyJ<rp{3OWyzkQ5ONbT$zerJz{rC_+rssl^u(_t5WmGmq5>NT>z&H_GPx2ATkA'
        'E5LWq&zoiI^etsi--onrZ&L+QR1Tu@&L-q4?L^w`ok+d44Oz-'
        'N5Klh1z*a$+dt>}B#30Uy@ZS%y(k^s|JV0}>1`6znf0Fe0rZ{6brbN*PaGb%;&Hb;}0){y#Dd6EgKLa@wM0s)OAl{(dWAgxwRapq'
        '}dW@O^;*Oq1VSZlVZqhQ`2!0;fE7{y#Zw<>;!jkp#_F8nrJ0no>6r^o+GTdntXU4-wM-'
        'wNG9LBfbY{KSsUtrtUYjJe{9^Afm1s)Fe$c&9ZXJszoUiPH6czVqg-OI?nwgw`(@8EH2GvaS<M}g9IBwX2oLUTFlvrgo-'
        '%+bgESBxPFh^G>7Y(cftb+n3f$tx=eYibof_jprROLW%zZX4Dll#_p9arj^8q2YNa(qNOFjjq>4xtMUI^?07mGdC0pJW`sI0@d3$'
        'V5R>M=^}4b<Rqf8Fhk(u=kgD$3&Km_6sCQs&(<acqA4#CZFL1mPmI9X6Gt$0>{z@>Z#|aA#Fs~5+~3~B*f*x))zNR^y+w=h%3uD9'
        'ty{JrIKTsvmSG+wjw1a1wB?a~WexnVY=`yj%XoO`2bf;^1r91V;A40fVsCYDr2Ux>>x(s#;eT@r%5ATpJwgv+D|zAkOr7T)-'
        'owp|H+3-SNDqB<@U_4F^|yP*|9`Im*<3`BhsteNBNcR&XGmEO5WElLA<~YL)(S-VJVuCxI_x#>Aw4yYxS~Pe>)-9mBYjtUHA-'
        '_+U}s~A&p!E7SUaEi`rk3-'
        'o$;7HcP%C_I)KT`)?@Lf2QlN*^Ei6)GK>ukaP2bXGNc%+%^#YVC=}|dHpUGBhd)G!hXc~HGZ7l(iVn(^s?r>Y#n}iFMI+W(ACgq!'
        'p;%)S68|LM{01e~SJ4%zi*$<{09&t*)kT7bHe6DZ`ocUOl{#6erUtufDdr_utwNjgoR?mDY1GRvzx2Q8!&GmPQ!E}{uAm&}sUSJN'
        'uK0=eV;J{P{-'
        'wr+BF4cQNy>6)if|<?>Sc4re>C5~^0v7IwPhvPylI=TZ`#bn7&g`x2nYy7X;n8asySih?tOT9(JFj!K@0!ddkkfH1vql#C{cbUp5'
        '%joe?7_~-C!es61}~x5XXm5F0>#cGYRR|kB}j^8KF1!!QajX#es(46OB-'
        ')u@A}Dx1!MMD)}*8glV6GgghD&EqU_HyiKTx8cx@Wh(PtdK29p3eveff10O%kx6r-fV5@)A@qg6^G8447`Iy{BS7{2z)}aLKh)0-'
        'atj>u;RaP9e%o0?mgu`3m65?I0AnmC9!}$b`@?S!I!`xU8@2*&m!n|y-'
        'KYhJjh>wkdZcYilbcw{<8+K#VjCb*gp(CzZ+M^^V4<7FBC`yea9;|+<!|1h2(xRw0gbDkGn7>F4bc5gRvq<qJf0rJH0arzoSt%ip'
        'c&{(~0g5&EBZ=@Yu(*m2@@_#or!g3BhR#rZNF#Kl_U`8J%S}^wnv?e9vqgH7y=-'
        'pI@p8U7=YQ3US*<1d$Y1g>e<&fIl}Z~6hdeCxz^)ph2RD~zp@;3QLLZ7UqR~~EJ>-'
        'RpM|h_Z+|yh^q0ED|xei1@o}_C!(ALrbp675|{yIkOJ_~QkzV9tuFz)O%SXa~|Bs2tF9i3>X$R`=}%={ARD>fI)lLlaOe_d3cX$r'
        'pp*S|vTg|85Bc^`5zQUx7VoE(ZqKV_8a96<cF&4m9ow1j9N&PWd35eDcN8KPUH&d0kv;>|+*>j971!+XMC<oOtPYXytcm|(V#N+P'
        'Mw5j0OxRsuGyTZ8xK&cnYJ%*J;czJ#m2Ipt&hP<|E;VgKvCEa)UQpHF_Qxg-'
        'l*YYlojTF}?sjlQlfZ2ayASP>8PQ$$HI!QI6L#s>Om?`TG4ZZdJtP<=f!Kfw>hxu1GdiPlvN-q;A--w9m%3YqeUs883RGBX-'
        'w&QuFJ`w>anD9`Q&8Uj?1W^o<0z7L6i%uw&EhBp64Qe*GONNh|w%)UQ6H;JM1GXKkYA({Rq9o%KG+|ypIxUo2k>2j`*F!*rga-na'
        '&Gy1Q1?bZ1h_2xe@YV1Go&DLG0BaW7~m5zwP2>jU^K3h*?aiO|l@fc{Wqx^1yMAC<H>I**~JqiUyMclom2m=FMaQ$8AsxBZMOa7y'
        'wROW^2hsLk?jb68-2BlG6=(_wBIQeaW{8lvG*or~Y&ZXJO$gsSMD(!s;xwHi(ZYn7ExQjeTdE~h$gO4*o6XD-2dc*}-'
        's_@o{QALb<b`Tf5sQXC_dyu>Y^)E$%4(*i{Mcme}*YjiFcnccJYS7j*LTpAQRCQeN)i1X(YUww4sHOyPEu>Qlf2)C>GxyJ~lD1k5'
        'v@!qH2Tt0H=$L3^iZjtkv5_$UP(#|4{2$L^z<gj`zAU~Y=K<NijJ7f)hWjAv#*g6Tw^06XMD6Xp#7|YoOO8T{r5vg?_rm-'
        '97SsjnpvdVis=bwkGY9QK+UN_@K$HJNl-'
        'S+m9*21#yfVc`(B?1joJ@+bu^@yK!*#D(nCauj6*=iwpL{O#&E}d)MC9dSr=u@knY9eBZ`_T;H|_}gM!0AD@N?#`pZexfss-'
        '|KEmdT3^H7?VLO;$yjW`z4O5&+XF<mq1O5U%UdJM&b&FMXv6MC{=g8Ux!g7jOg2W&#qsV|Ugqe&jR8}ZbaiySVa^x<~6U-}-'
        's<OR~KuA?RBA!-Qw9A{-9!4S31xB2EE9p2mcT#<fSVogCo$o}7(lN-rP|2O>f^!YNcH`4R5{V=Q_1EXHbNpg!uZzq1(x{a%@tVC;'
        'lEyl0-'
        '7&}B6*nRaLCam5BBQGyV*uL9m*S?;Ezx3I419q(?9;wO|aAt!mPXk|`E?l{abQ%7&zr|nZ3*_(eQ$kUxd;oolyAZE^9UY{dyQxRV'
        'xap$ZTLC$@zk$2L0U*l~u?82>9;|`BI0Hmj-'
        'Ui~0Q0I7EDorqk^WDR~?$Pe5_G0okt**01?$2V_{N6qZhSh(Xzh>(@%xnFp-y6dH$@!2Fi-Rj-LR@-'
        '71N?bAOG}>BK%lz^HtyPuy!JM<_VvTr(Sf+S@DK4HUOVHTnKu&Vlo+<vxdPVGvQ!!VWwOB@lklbAAub~S{A~U+e<G|;S7)N9Bpy7'
        'Quj;9XIK~^@vHE1A<PdrNTLf!f26F8Xpm7eZA&<y^86(!>4rx$Lw7SdlT|xKxNb7q8Wj5Ep^@tBjw$F$q(<hoda=*xsHXU>S{-'
        '+Zz9$huQv(S73p#9c=^2^U+&MaMF+Vu%*KAtlv##8AZ%GbUf=V5wcRbj%Jw?;mP=^=L8B^RqJmZjM#q{%a-'
        'jWrbl4>>zJ<G}v?IDhU8jCHjHUn<Nu{3rf-cCJ~#zfj<LzDmYBT!k2X1-'
        'oVnKLh(W^4dcG9hv`ZF0Y4laWD0eUh)Ei)#TO75$)xK${=+h*$DOKC*Ujh4YHh633D@qXq;u5Q#hAg=>8B{)Q5Wl?xDf?nxrPo2#'
        '@cbzCyUa;T!MY=a3aHMt{H}8SaIz#s)k%<z}y47v%G}F<Ru)=<?XS$=BVgBrWc-'
        'O;NP^j?uC?oxePPjt4L4YhU=%+4i1BOo(k*YK&J?T)0n@i>={cYFtP|yvTbn(%&{a+F$h$VEMNZ&mG-WskJ=RRc`?8m3(P-'
        '5?@~>i$P^sF@giU!L`?cXZ%k-RXTEQ@p)@n&-'
        'P`8DZ^i=0ZKWl1Ab_5H93U)P~H#gpCSAO?&)hldbA%RROFFhVSu>EFgO}NM0E)9e~K}BqqR|`yAO_+e-'
        'O^F^+swVMC}N9G7Vu*U5`i)p+<`66WvFp%~`G`T$hh9yhb0Y>>Y?6yyu@rua^-&*j?@Net^4fx{a|WI;-'
        'e2NShE9>Wi50Q26?IATZb;5y9?A4Aj&c-rvLcWBC3vxsj@yo$WN@Vj_It?PiCfT&ihFldzw*fwW^)QHC(*TbYv#4_6C>`rC-bQ93'
        '`dn6WxwXT{P(O>g!QCrfLxxB;s5F7gG%8Hscyk3?FdC-O1cLM<p3RZso!uhzASp0mz19D`yRwv69dp0jx+VGQG5EW>>Wf8pOq-'
        '$z*LB6!PZ==tdrG#&gHAzMB|sPajW&=<~+41}p6<MuXqJ-8t3fv#oyCzO9di?0&t9(5r`p+<L5>wO31=Eu=a-'
        'Yn7lHj0Dv>nef_uOrLid;j#f1|#kJ%^9hQ$c&GaVxX2U&5Y(F0zG*QHuBQ;3O+qCToN4M&jondBic`W@5ua5i#6F39qh<;R?+wBs'
        '^HLFC5;L8l{S=R@?3KfKTu!9$Ax<F{q==>Urj!j8tx;J_S7OS(7vxCMs4a4rHzjByZ=dbybocJ%W+j1l&@mKj&xx?jrJOp8Qw&W{'
        'Uh+i1AKkaZ#V`Gg->(1zF4-W_sJSp@zWSQ!MkL{`d9Ij7%=Rm?d529*Fwto|3=sGuhDSyYw+jj`paq*Sl$7jZV72T<-'
        '3;x{4RcjY!~9594lnn$y0m|pw{&!n(eO%XXT6CRS{)*1r^3e&`(;_Q}ZHUA7_DFKW(%{n;QbgZ-@DNBO<_ytIZ={-'
        'B*eD5b7<}MZ#XG{(7oeu8H!lf=@|^;a!aNq>08CsQ?2OrG~2=%}oxHqN9RGZ@Cn$^qjg}bP=BhcsNoClnCcl#IYeLO^YEetw4;gC'
        '%ty=U|&tDv?SI1r{OqOq?>)!S4_WCDdre2)0H@a@dLeoeF3Ec`KpF8nZA4u$B!Jmu(l;z&-'
        'vBA4aee1JVxSA&#NJg)Je4#W`m9k8&G`cD>NKikGjL_AUVDcIr~<l%>4oJJlnHtj9Sy9aJaGyeTf8Ph8cn%okG0EAyhfvLYdYfNF'
        'sG1i8F++t{if;4`DD&Md;7QSC4T`X?D^eE2aLvOqaDO(P4aSfV(j7(N29SKGdK1mg>Bt5<cz@u(vZobwv>d+iUqSPiKf#&$2bSt~'
        'iks`Y1lqwqibA<PUMQKhVL>B323OuPNbvf>vlH{)zT;rN@=XjtxRddbG5^DiwvX2EPpBUy@|Ju021JaL?rUiVUGIN}up^p)9|DXD'
        '$9Ircd#I(ocVbf61?YcQ_7wb)GQK(UIhj!E2k)F83|+fBp*fhu5I?m$m3U`Wey>u0eCS0k}jHAVwSE3g05iR9?t)q!{Ay^}WcqAw'
        'S@71Nq9k(CDThoKcRqQAWV6y^sVdBHiXD9-sLdPLIy=)$x{a)4wGRaI!&0WFX~!4N{{5Q7TRX-'
        '&G@UZ=%Qym8th&t}hSrs%R}v=kua`rTUjopfELt^kN6^YGQ!vySG43U5RvYIr*MKA&<hnozPlHx!hicm_QdQtsJ741d3Cjw68J^;'
        'wYn^hw%?_y}2$YoMKd4z)8yqf2PxGa|B(;`lrC#^}}nn#lN#BqHqMJPvh{bcr^YRe^w(>HV4&Nj$AhHdHQ?c#zs`1+l1T$>rnUem'
        '#Esm8qNDYM8f%R(UVBIpJ<F0?_03Dup3>m6pKUy^n|Fw_WV}Vcq&0`dLB7<cc4uFI5^7xwpa_8%I!m+|4oP;ZXx0NRs`Mnmh(2e#'
        'ubZ<dxBgXk)J4{o>PuM!fb$jzU~T?kY~(|R|85;pg;c>TphJhl$QrnU2W*=Xz*=KwFodagXa0e$e|uzpQ#RipU1+wAX}qqD#<{U_'
        'hVshGbc6>g~?$Utj$7VsGqc(@K230eS*I@L~&hWpdC+n&T-^RQA1v-'
        'j$vQ$1b?<}iRO}_y$dBzIeQp$wpX$K>AyX}eRw?S8^ib)%CK)QMQLt4B2VoCC-)U_^BYv3Sckm*Yf;VcKky|=c7A|lrC-'
        '3MTCn|{5UCwRB=sbu8w)zL*!%+AuI)x!&?B<EXQ(g#fZV&^qmAvUrr!Km>l(y13TXCKMcAdysMq=dKJq`pNk=|1IV=FR`6=Y{!Vw'
        'edP1x6<wOR}-O=ZM++(Tax`Tx8#=*+!=q=37~Bi-fgs7qLzBFOp@+OpWaqe#{kohMJOCY=2j*0o8i6eNYCP8@@_;tY7%8G~yrfUk'
        'osS(+q>6Rd~$hk0Y|xBQ)T%OwqkJnC{eu)Z^#yM#Yin=i}<=O;u^8_AQc6A$G$nu^d{orS!_a9IqV)PbyKp7Q>$`vpfDl+|W=K_-'
        'IE?}zmKI!Lc<0IqI8{qZ%({qYM_AN&$^#5>8`-'
        '$T9`_0$XtbOk8D?&?nT#u~`hSyD|QB5xd}c@k}YDoC@EL;UUS$fP=|qPXzMCTIxOLAIMJ+5?sNM1^h0)7|S=`e;|Z{nfolpnh9N_'
        '&1k{$!8XzpL$$Os1N*|ZHc$`A=yy@wPLD+Qu263r|Ehg(){Zf%#$O&rq7gj4$>@opZwD(jaNc;QjE|CWNTZc=qeWr^-'
        '!0agaOL8ip+Rv8)=-'
        'B7@Hr5yx1#DgL*iqYSreaGEAgW!HcpUS|A&&4^vDF)8Y{y9ft0D*|{aQucVjoj*ARNS#|>WmLdE{_S$DO5YwHUz&RBt%ua>>g&#3'
        '^b{%l}D@ZS_1+ILJ`eSR5x%+c8A6bKX%74+$)o2QMNV%+!um?wxXeQG)0}19B6g`65iLX&XI90hQqQF%VA$Rs5?Fw<2%1-'
        'ozk`|3KK!)2R6#Hs$xwp2UK=Vh}o<OCK8ZAzB6lX-EhxH$}XN>LLqwmZ1AW*|ajI9R5*S?3FvK&O-'
        'l;`C)A<aHZUi&<0u5;kB&V#4NoS1%AejahbkI+^|Io4Jx;|BJ<o62OoAna!@Mn`3iv?wE%cecEDOLi|u!AFcP&(N9U<!su8wpxyB'
        '$mjWnf}#2Tp;$2ePCl$y9FL@^5DYTzCN63yNJDEW`PkM{nP>ftJ}s8*mmB7r+H8UEGonKfab_nZ7rp>4tpk64Ex2=Q0J-(3I<gj-'
        'dp^U!xwWX-^*KU*-U>;EG3x#9!~X6GAjwd;CjysfggWbU@I1Bw1EGX3#h@YZA!79|An^1C;-'
        'Ialw!K6gWsV}Z2k<mjL5aa}u26X!svU3K<YG+j3S1#zG^`~U*XCoesTc);PH;F%eMWT$@zx$huzjYb*96>=bCJdcdQASK^c)JKZ^'
        '7Bd2$G?B_+RUlQrTWj!l*bsRuU}=K%o00eU|sKeL^xH9T}i>CpyG~`F#oT3eOG4K)`h<huI#kHrbwqCx34#e}cV?^NVEbWA#I8oJ'
        '?ER=Lq|ay6O9-I+`Q%*f!w&SKu#x1@6q3;7@-6?kwSdaV^RYtwzeue}TWS4!Pfch)5;!UHR5<dT<^!-'
        'l~wMvi+Z?kciZgd4D%T<><AN^pRtI70vz+Q0t=tql4>EdUqQ#NelIbGS6%QFD*I5ncd<l^^ft{O55`(F1OKC%*(JJq35U$`bh)!R'
        'ivSqYSiP#F?1+=jTrd@D2ZeD2005pdl>tRD2SGaJAJ1<hCN}-H9V7p4YK^BpY#3AmGJg3?yk#InLWHFFk-&-'
        '6)%@tjy`TSRDR`5M@d=k3cYtouk!+?LwsJ(bkA@PmhnA5Jcwt6e6Oc`@2*65Q#q1@{SbHi3|fv6&k(lUx%J>E@A)D8`O{xgOuj_*'
        '@wG_%@pItpmq^&Nn)v$x#4ZmIYe9N5!x~-'
        '0I~?hrX2+{Yys`yJ_xGVb;2y*lm(k=$JvYG!7H762<=R)slBXIlBdka_HHYcL`pgcLm|x;^^^Qv0A78JC3ie?4vfzaLVIF4~vu4?'
        'zFs3D&=zDsQzRbF?2Jw1l&|7p5eAYRj@Dd7R<jHTjl1Hm1-%$3OIY?Pev3{DzqoYm|739W+c|X`Y`kAw7!{;<#``ceeMf<B-'
        'S{Od+DbJ(c(N;&#tK<al#bU_#Tflg@rw;i8Rx3k;W7>(mXID8o=-=Y}-'
        'QaWcByx_d27l^v8TMxhcfyxpkD<Zv=g$(?pIwj0y=zhN(-#Q6uoG3$dhpYh6Yl-fpJt6g>b?CDTF8HJ0P&YMAkXkLGVE@W+`obj;'
        'vppJAlcwNtd4I%nacM_C9lxpew*}?HDb*a;B)*-X{FUA<a=o3*qh%|O^;@K`D!?>zVKH$E8AaB-'
        '>I3nmUL0LhYdncZ$wGZed7B|Xh^+<h!9WmYBj_G#Y6k{ONZuQhWZ{`AFQYPZ>yGwQ^OGCrELCt=K^K-'
        '4cZ~h303Fm|J%*}evr4D84AR)=wRzs<O_v4N#^s|zE2?@dGz{uLZ24ihxH5c+FdQoZ#yFJ>R}WfTn(I}abZ2>v<!Oz^V2f?+2Br5'
        'AD|k*If~DnZE)TAPguS2H-r&q_!%majyHrP-'
        '2swleelHpwf2{hA^#m|{qK?Icmn}Ca#R{u(Ho&jJ@)|y!Ze|CbUTt1e?YeU7UU2Q^@plKnrsEPdnb@~bv;U~iN{g*x|8Moki6t*w'
        'jW9=)cTWomEs}pU^;~IX|NR~0k%j~-H)yk4Wx=3=|?p(-'
        'SOmnQ0WlvGCpQ=5@@TCR2C&7H1MGVyC0lvAKoAA{~C(TtFOL1DmOvtpL#m-'
        'uJ*c05V@Fe0q%AXC&!?!Bu|(pLm$PYt4y|+w6hF7wMB>x^@Guw{jlHqk-+DmKFV-'
        's`HnNh@u$}a_;ZZ&Pf}dYej(_e?(1J8_rw}R{O|=lmd}Ol$|Z2rRzy`e`K)a6Mlsai;`PxNsfiqwy-'
        '2_I4O(r_5ccQbp>_=Uj*7yWq%ec)Jo9BKx+h_HbSu@sc4S=JfMV@ms5T5y6|A3cer|`P;{FDyjDtmQ*qJF6HkITvjluEtPv@jY_6'
        '4D?JFAhadJ^J5OKOvZHRTyUd_Jymc#Wh;$bXK-ti43qOnNgt!O~u~=JwyMtFgYYdbMnh)!$ilcY)ho`fln{fAzCS&^Zg!)8E0GbX'
        'kat4bn(|=A}j>A&UCCr#}1~?;@LgYs!JI(M^6|#xZMTI5VC<wFcY?%JcK|_Zy@gFK$H8_D|sZ{yc<Ee+OX`--g-'
        'iqbPs(qbAV_$g~&sx(!kdaLLA~GCK>g{I^Iauhtc!4A;}U5UqY5`A&+|A1vXnehGB}#6t<%Fuk;sw98hM+}nzz>zlb+>x)t}`>l_'
        '%x*O<q`v8X5PwKMFzVvf8Z5wPZmlBTrbI+SF4cJqUcv}-'
        '>gt!a$CK+Cr{nfm@phINX7iGmFBGAA=rg46Qy|C`~duwm(9!Bi*h5Kq9%5qhq+Sihbt>w{UPkrb5I*6%;qbPrMzWW!fPEd_Us1Pq'
        '+L`BkFr0x0wEhpEZ{1ACs;v4RyEZ3#SR||a=*VZHd!Uni(SOwR46A?K64d{<~6F*HDkMW~l!KC*-'
        'MTR(3;Ozbw6ZFR!3HL<o^ie|Q?eCFs>syp){)}38B?RnRgOEpOP--vF?h(Pon_q9WIQJvR=0%%)??dyKt;nV4WZ&7!<=xpXEz>(`'
        'M#5!Lq}AQ5k!N<pyzcKz3io7l22$=<bA}`KJdwspj}4_V$(HR^X8ZUXpEDQJTuw4H4IYk<l84rsM?XCmfYHC%1Hg3XGiz+a_mC0='
        'YW<w$sfs?4x-{MF3hJ%SA>;Z+<SK53`1&^pIr1gq9v#9!(OqzPhfx}>jHF-IL-ot|V6u^M(0U9Up?p97De(+(%=wM5U;jSbXH7!L'
        '*f*gt{%tIOdjdv}oq|y>y@c8S_#7Fj0hIS<=#MhQKpf>hJ9iPOhg`M2#QEEic4G^gylx>?=`b?)uYrrwDb!eA<k&epF44kR^T(})'
        '35IOHv=yK4a0}Y|zebtTHi&P3%NIV}gHq#DR3Ozeo}8N&F;2!y9(KxF1yswd9}B$S_{^Ct@&$E;slvUdezo`G$r^_6d%U!%jQ8;{'
        's_HJ)d3WUAlacxVcg9AQhSSihHS_oKU-'
        ')c(>ObdsKR{dHL#f#E5~@s(BmMdYWGjAyc)4%jzV}naQcO^NgZz~Wj8#r!_QaVK&bRRJ<Av0B8UL?A)uoNF{pKS$&7Op4!d+?17|'
        'bNxN4-52qu!Z<H~#VpR&Cr0uT+0w?y@V@9eqjUaT6^eO*BWb{&8ed-e)O(i&C{+C<@X-'
        ';LgvHf95+Fp4`h<8Xx96eC{}*z~PM8>Q1fmu21<OZ8;uAc8D~+0^@yDkIJleHgiR4yHRX(QvcceCJ}+X?qIG~#rA8Uy@KN#ihi|T'
        'A+5<nZ&~th&ul&6D0T*-'
        'N?M*Bi%?Gu<xwNnEuY4~=5<k4n4WHYeEEa$m_FV3nBHJ<urZ+h>d5n&!}re#^HKYy)L#o_UiYPCF1Jvo{|nM?ZblB_5OHA>?0)(L'
        '34RZepP+$*d$(fLU*5#1*T&(>+wZ{ri)HA#`yG6CeFmGw(~&g(Ef`LC3k$|f6fl2n>}0(1#(2ygGalPcUx0CLI$E>b(2^U2-'
        'b^p@xmFkud!feW0<vyxLH@lRNWHQVpdNhp@?p5FS%`$|Kf(L>9%+l!1!UjeWQ~Hy?^4`U-OhYhB0ls9@1c5%>&-'
        'GnxY0$J5FeJ_`wp3kTloU&%g;SG7jSQngSiHW_G<3woTBX9ilj6Zb?koag8nOhevjy?;nJf0;pd=uT(*Bgb}tqg_9=h24-'
        '+Mr#wEcrLFDC`5Mk*Q7m{ILkO#lC@CR&7e)x09_Df*2o#nlKMZU@qJ19tNJmryc`v>ZO+X#<s@ICSc9$(x8U40`=oHCmt_cx4sYZ'
        '8u+eH$TPd<2z)JK^!!yU3U{0pXL!VEveJ!oR;VZW`WrXChvCb38s+vKYHhUxZdt96B>C32#4k9|!8Wy5LjH(BvYIOoeZdr}P6-'
        'uWdoC=}A<I3^04fQn-<}^}Biixd%3*(Bd-JsI?mfI)_wcdo5MAMa%tw^uw!pvlF}dk`Q%7J1D~C!ViLWO~188`n>yRussY(ffhkL'
        'yQf8CsZ_w0<uz#?X=V`e53NCaq?>RLB{o0#o3qd@6_P&k12LgSHpBZ|Wb+IUUyq0gN%o8+!GgfWqo35?s=vl$cx(D4Mo58>aYMc0'
        'rK3lW3VXF;yj1mbT@{h>SV5X%ei@M$HxT!4L(<iaa5%gU_s*Zetoe)Zx7XjqtAy*?vE$)Aa||@USdG*<Q&Bc{EG|!Z2d^=nd3!qE'
        '9zPAQzA+YWPn?cVKKcZkPsl+fG6aLECg4b4_Qx9%_IemdHbsl~U5M}QK$bG$sIV1T_xF$%wZehD-(&n+b6|evN5q`|0bTov10P-'
        'Fn`|#|`FFPtW<1*WDe8PT$Ji^ox%~3AwCC(sh&{ZHkJP`66dyHY>mNfNd57QGPcm8@VPPip;N~(Z|HKbaewU@8_Q7Gq9N!GCBpO1'
        'Do>>!-'
        '))(?rJA8b&YeRABqgBJXU!CiHs~{sZ^wpsqD{L>M;?N!>MohJ(kq0U&WM`J2@?zwS5XXBJp+@KULLU__Kye>3srO~eZ$kKmjZoP3'
        '1zvt_EM9waEZ!VH8ROm>4~wZ2;W}w78YaC1|0(0JVjST<W*XiaKV29v{rw%xUbGyaeE1pG9+rbiTp|Y2tRRUY%;SxO^>t~o8QMv^'
        'WZwOOFyDd9JKrJs<~Gvr`UteTi&w_X#Pm7KVRGRJ8V-F8oFLD9@Ea6(J>V-Iea~m#+SXWYf8`<uBR>i-'
        'ymHLz*tXVos@3}aA4_6Rub0LdUgWY|ZWjICex4XFm7nUx)Q4NEWPX6nXV&I}YpnzqX^PMT|3-'
        'ny9nzy!vbnVp^NzyYSWCIIhiWF+L&trXQ)){hbb4E3XFYpwu4nxKyQe<!)cAq~t37eS+Lf-4P9W0iHlI%VI`G_P<lowgH1a-'
        '<M>Y%pkK3!n<L^u$?egXX?0aV{DyNM@?X0mlJ7qfY`%L_G{8YR%X&PQ1GX<|ud{+H)H9q>sXV`dB4ng8%NK<Vv7^f>}{QfutNYYH'
        'v?sFem_sC=2CXIFHdn74*kFEe^l!O{!!t@0g_38xd{c$^Tt{gz$(J#?Oo}%^8YIw>0j7E_<S4A2p>&|vbk<keaX6y?hOg@X#INzO'
        'r;XAbc@(D_JeTb+ZKOg)({Bz^fR~JWnu|4+O@S29Ow$1pxHWL*=)^JuhP1xrN^PRt5?`B>tpK73riwkj+MhD(~m+?wdWsvpnoyQ;'
        '6I@E*bg?MVlKYF0p80U2d@xFJVbzg;RNwkLB&E3Sm+bI9PLF~mX*z?IMjGMX~?@U{SS4qdnPnrtJtceJjNf?itj?oil<L$|FF>cC'
        'SygqIw#!p{_b(?>{%J<jcn`^3wFHQwVx_&TLn>41OkoUcD`lxfbigd*v1f5@?br6~AN73r1OnS%)#>z)<V9zI5zi|W3{jwKj2i9Y'
        'd{6#1E3hAl!DF5kmPW13Rx?+u^3YE88XDjdQ&eHhB0U@eyV<382MX2$E2<>a3u{VA$E4}<}%k%aUvTJLJ>f5Q_)`h~}*ZM+kcuh%'
        'IlcMVY=^~%UX5_;>sNYsUt$`=&;6<ztNW19gu67T}tR>88Di3rVdXv%5yI(G#xyZ*sIld?-'
        '4fT~J2z1tfS7<mF?eiFEHdo+&Y9nc$ZOFc{70R1F#DuBy@Y=McSTbb}!j{hmR?Noz88a|$@*=!BV+p3tT87DUR^Y8E^DuweKe6GP'
        'J(#m_6?Q!^K}<nBX?tz-'
        '#_FJt%_+nh2%|kf1=SW8(e(HV+PoD}Y_EjYAa&9~MzGO1j)siW$c<2fsjeE_?T*8b`j7O?I&_~{gP!ASAvwFA7w=ikKR)|YRZ65i'
        'nUTj|w>Vt7)as-BW4ZD9DI;qBoo<v({tf;^9*Akhv;eaLPBxdujhtUZQz5#`vym8X3m<m_^w*U<UHcd@hR*hL8F7KgjMTfFk{lA-'
        'Ug0`dapZp7Cz>?jEiY%~=;Evtpuc?(1ND4<MFlK8!_kqX1G6(b$nS1N;f+mjrTm*RZ3ae9nu{N1%tgz}rKnjkAKPZl$7?g*#l+d~'
        'VKQMqarO$lIdMLge()(i`(iW3PhN_{7Osdbj6#2~lCVdF-'
        'A{ns7oCmXXdUvpn!?<2d#DD=T<@YgOowVh6TuGpaB;AQ#iNVRysre2)6YQR0k}{dcAoqSy{FcqpGM=+uTVfbzwh`4h|m3ipogamq'
        'ntF)atW4|NVn-nnw26tMdOj{KJMz#qi_HI*=fa>LhaS82H84kbE#A|KRtv$J6lfJX2;keBT@<C=rGy6I-'
        'jWl*}3L2zO$x`5BAhA%`XylXJkYl5_m2<`<17hgTMPY+_xyoP5}Cv2icjHmex8LiIUKmY6ySLQwTh}1tkg_5q<1)%$r6!bNn3Ko;'
        'L@0e-XSEP<~HYfH!BZB-~eE!n7rrFmoARr{7ue;cEQj<8^pz@_bzL2u6H*AUZv7pgT%exR*&^4Cx&jy)je^F<R&de}q~uB~*H-'
        'pg%$fEurf0F}M#OdtJmh--o-UD&itSk(20-OfS+t=hvd=^ak`&{!34<NB&RLV-'
        'K%~<m6Yp^za&K$C35OySyE`=k~(&{t0;AI|k>Q2OAwP?reU1W^?l&-'
        '9t>|`tW*hc{<xiB^mAk?3|{Q&FxShP7ryZHCusvmMI46hR&#roVRF{osnbbgT!$`$VhfZfH<~dpkDTW`3+(JrjLzMsFR&JJta$m{'
        'st5_*26F`3e}{)3%zc`{@5l|C~SdPZZnq7Ux>etp9|lmbAfjk;nJ*`cw_29jGg^1rcut1o4y$1NteGdZZ4Klk6rTaN7MtBK`As28'
        'HpZfcf3qIV}b#84;jk+KGHnhk=nw&#yZ2*(MfsV&;GB}L_I<4bVur-I#3-+PV(@uet`5)Z!}~PceS-5GCBaR*LR}(^k#-'
        'P`cADw;?C9RrasVf{7Vd+Sc~qH>p0J&+oU0K+xg6!+j!<5vPi$>+}wZy`3-'
        'n3{zH2^69QCKD$_%mpOp;fwy=&W><cVKW}*m<8Hy;4zKir|k#MH^$^7**_de}wuHZ#JHe4LlzCl8KQ%ZjDt^P8{C1FmNL&9v-'
        'ksTT+4GZ#tcYZZ2yu8s8_7I(M>M%RI8)fAA({B7A{C{o>#>_$f`^!+VY%bPMnJ@7F6w3LjGnZpL%ljG2@b|H^DDS_(;uRm`jS2Ii'
        '7Mg@?kt15jH?jXahRx>;5bk}^dgzMKL|-I3uca;AkF_z>5H(&JD0F#*6x)07GrENkFK6VWWTCC36tx*KD2(z)X<`I0&<<-'
        'eZKUt}5;(UJ?Z?(4V&|tAIK38qCsw12da~z*pHS+fE6iCH+}(*B(rww-HgLH&Hllz${2%QpkMOy>Dbe3vO8L(d{=5u-cK-'
        '^t2c#I~*~!QiJpf-'
        'K2Y)vs^s;@%4Moqr=Nh~BWSKY#iJ``PWI+r}bBbY;oYZF(U<22Pa85fY6oz5M4?z}y=pG~~dN5NsjLd7_A?VUJOqn?k>&RR6y}uY'
        'ii|1e-@yQ#+G1F!($0Wjh0_FV#>bb9vpN-'
        '`oe1;GIwT}GO94H1vAT7WW4Vni?=a@i3*!M@XoY$nQrm$|?6|0X#du6!aIf(Fkn~|vgEmH0Gp*Z3+aw5+mmHKU{j{%YrV$s&xjQ+'
        '-QYJp-'
        '%TdUFBS`Xvh8!>onH9Ajyjl?~l6Bn%pcl2|F9Nmh_a7$s2mNY>hjZQa_tGbsjy!Sma6uzq~R^8?CN9VMvGu0Nwxf^plo7b-'
        '^<cITLSQDcj+)<u`)KFuf^ehS@ZzC-#h-#qXxA#9{XH)8B_koWNaz<6AA#dqvFEtZI!a6#VbBK;WNUR&`gS8<IRU^-'
        'DOq_odzGui|k>;E`e-5^enGAfe6k79U;EhQOFmA>QOe6d!&LG@LS2At+=7d?8y>KNyUAu`q*(4mZb3>%a2Gwf22x|jj-LN-'
        '83j<LaK&n1kC>9YWx8QPh3t|;NLX!jKanb>x<RVaXmL4AhqV_`?u^Zh<N01$KoHU;r$|@>}HaQG7v%T`Y2yu5t#t-'
        'iUXE!2uFY(T?Payv3b0ph80LViRL};Vg{SHcOF7YMW2f3^}TiY6K&wrNhuYKaV_%r{{=IR^t-iUJ2OA_v_*-*s&N?$g}?#~<-'
        'WDZHL93(}T5b9+p?A;aSOrJSRGJH?M{^oL+>L?>O<`V2pPx6m$%fs8o1eWs0Q0h)SFVz&O4tHQiy4v&lT3kK&F;0vhgZ}sC;rPti'
        'c$KvN<XJ1J9+qO_G{Sz`LgJkT7(-'
        'k%e%gF|vVIF*di4$LRyBfaj33I>b_;XJOk4JfG=;U<ZsM6RV+FWe{{|V4K0{y7w?O`B0e5K(`6+wSFZv&%SO1^rwIprt@ht{Y&rq'
        'ISM{o9d1lXK`I9)89H<q+iptGX`9;bhV<mZpjcz6REe*8BAukI7>5iuarLYvP$l-tUYmpH_wUEhR4-'
        'Gk{JvFi8jPi`OhgF9#lH4yEh5k9~)Pz%#QBeW&sdD1C~p)P1nzaivHS)2k=MS*PIR5<hSn?Asv(^-pxlrT7$UO-'
        '%I1l(L4;BTdbmS}AtR~JPdkD#)1D}3*Kf@B-=xXWjwVdX-'
        '6NBr|w@>){}`$_+&u`7*=>Po_yGx?E;$%)4W4C=T>W6YS%iD=YBqe&cP1dNOepn|9%D&i813yJ~}5dl|JL_szI5oD81XrUXr=>?F'
        'bX?C%ZMG!<my5IYz?rS{3<RtM&o%iT&&gu76-Kwwdt*WN@YRvo%#a)9;#ZaSh_{4M}#*dx|n}Y{%Mj}R~=Sn<F^P#-'
        'z0(gqCDD+2O<SF=VTLxvoT;iYBK;2J3gByB9)_8DfK3Y$cKH^tEC$fjWWG6T^tL-DH+y$<L)&<!bG&_-'
        'e%?UMStX8vK&_iZS6v{0q%_I)0SUnH-!#u!KPTh0o1R5guqWbJ+h<APuxyK6hXL_Q*-'
        'x*Six%jjBCF~qLC;I5At|}?xKzeRauZXbk)=`VH0ugE@?m~?sSG5OOi2>-'
        'Yuln6wx0kh0LQfU>p_s@}Bt@KuI+50>nE8X#C?)@R#Bw%N=NCZ}w+hnFr=fY;1elKd0B??&Cd61H^6|{qk6?Ch@_``3j3>Zk!l(F'
        'Z?o6CMw*?24r6}}q#Pgd6gjoQ{_eX2GH=?hdg^#-'
        '<np0K)jf82#ezc1nAU;oiF3=3>)Su8%bqf8pZiF|R>9!kui3`aN=!>@tSH75}j6}T^cViEryRBX5-PdX#BH3;UVE-lZY!~5CiZ6O'
        'Heb9R25b8r*A>F$SdApXN@zNG(BKPqL%fHrZt-j*_>Ni|6LJzHNQRc97VLd1G2^#8~Ue?2ED-'
        '=*<dr~g4Q>Y7SEI0shMxr4fX#Rb#gz*2AQ){bAk$&kA;T}jn(jUqM9~@sh3vCI+3vO<QYTAd;OdO3*#(sc*jQLo|WsS)0N0QHBm='
        '7mkGt6WnjK@vI8*dxIV#N|<Cpp1eo{y-YU(gfe2%U`LEpbU%lqbT1LvZDc8+2qRXmZ8F0$0QbuR&DcYRci=(WN<q=QZc?w8D$9-'
        'UeQ^9h{PEs@NHN6<tYqx@W@PN4YC{lv^m~g`@w;6F~nQ>1VvqZSfIg4$II=>#ifo6OV|u79U%KT<3*^|97MhSL7bBL7CZXG_9JCK'
        'R*99;IGQ?wyS0PK%EVG{UH2>8YhYYy;=?O($9jgbcL>TD|pQw<RqO&M@>2T`>Nm6z8cQRIJS0rnxV`~Lv@ljs*`;YzL#R3${H2Pu'
        '26mWA=HHZbjq`aj3w;J*BcAiPa)jN-kHstOeTFy5%$4m&zTOH%nQF{rr~sA8tQ#*$>xLbEZZNcSG;jMDGRY7KSQV9f+xj0aVN|X5'
        'tp5y$~=r`)f5|QFQQj<82yUv&?~kAggei$r+ZH6NcZ$yD#Bj1)gUEIFD?`hc0v@l0cA>s5QmldB9tuu97XHCL*q?%in(s6zp?{&c'
        'l-'
        'd+9t&u$9YmM>CN!>V&|qnby4CaXSM!rfGF&DW#GLIGeiNZt&HswOhIpu2uw`*}47%^{73vVt^b?dRZnzT>B+PRWeAe&!g@_Na`m`'
        '=B;v=pi&7b05%@&ko?ncSS(@;SiXR65ryi2^&gv5A^!QYRd7|ZOQiP5;pg#B=sEtw99%n#miIq=IXMn>Rn^d}!hd$u2LT=s=jUWt'
        'V8BWP7RK$PT+m|zE#W*x!v`m5-'
        'x@<&h6A&RZEcIAYtg3X#IoaK&!fQe!YT?a(LbV08%9k4Y}>4Hc1HXtYAI?(@=d{8~^u3v_t6<?w_(i2@-'
        '7txjzh1&EeJSxgWKXLcol6$DNUW|IHIjFT=h`;(B7j{;d9prvr@Y|0x+{>DJ0e`k9(OCygaXyMNjzfCe4RU&Jd8iex?_W%AzeYGG'
        ';|J%&1N);w{AjB|ORbu|KXHRBXUIOA49(=xm|`*s?-Ays$?ivz-'
        ')B6>h+^!B_nF;Kq8xV;|Hhj}+!}gL71?dDr~udUN)Zwhg0|qD=oFtp<b~s?t!qR|>@nouwxis28&qjzv*m<w**^3r4x+D!Y+b%dz'
        '!h>Q;=NAf3khS{X7JL@bWiWe90r8$i<lnhJ<<iIpwFwEpewdVMx-}%o$cs-){d;Bw0;*)f$~;_a9*X;R-'
        '!{K$K!GZ_>Km2W`sjSw%@pN7L@xO@Mk^M7&s3W1?-mgSIO8u5XbEK*S-'
        '=1*X$<F8GhCctx{KLa$S*p$sU<Wamb;3md)H_d(;@TKWFI4CHsF+A=Fb8SICiIIvp)jjmh6nz&n)FvRKP_y^#rvvm~R)=Z~7i{0{'
        'fGw~VoM<3hBn-Ek~Ehs%-'
        '{!z(8f3f2=rd2`$)PqemoAtB}rt_0d3hkUMHLmaJwuq`C)3JFW89mz(*+JR&f;Z3g<(BBf`{1U^Jm(XV<8;HlOr+d0e4SEnhTeJx'
        'r=?Ucy$P9HsYaMZPT{rGtK83PxrxK+&W|)=Mph9;=A(}<E&?!$r%KlAIo6m;EYBr*Mj^TA?ncq9^81h1v%K9GkY+l#kz8<z0#CK{'
        'TPCSPfrJM0Wxe>W3*MuHkQFbbt%8G<JJ+JfwQ5+Fsxt7(0R|0(<D7$h2GlmYska3h(k?oHpe?NT86v5_4P_E0cA8I^a|L%x?;+uI'
        'hCFuIuF7$3ZqNOs#=3eFfZ{2|Y=3b<R97SzaEv{b;L-++JRAg*}IF4-'
        'p4*3`*aTy8WRzMh%aD*`vUTg<GpXA;;=tVZ*?o!T`Z3|tdHTv(YMPKSFyvSM&?%sNXZVC;eCw-xO6U1SZE2}65=(`|KyaCO!&rsm'
        'F2Hg)>y?Z5k)H2-'
        'jSda2ETM=Zn5Y=Y?hIpMN0{whn3;&{^9p^hJheubFUiYx_m7XeLUx@f*sW=_g*<?FSyO9^W2h9x)=;?e&d3!W3>|YG58=;>_5Vas'
        'e4;Fn#oxTHh&fD<j+r}6@VTQ1eCU6{*5#)1*y+2t$WY`$2G@oBehA`AW{@l+8@8tFsrtkOjSLXG}MAvlM7&o0L_ntm2C6T*vY9-'
        'k_`5Ur_e)1Wzn~ungaHM!j{Ds-Lm?WP#elB62O}P?b-'
        'J3>vZqkqFzGaEdICFHynxli{ahwI7#9QJ;3h5w+^pn31oOpwvJCtokS%NiRA|a00*9omO54HcBi~Bz=fL5F))B@^>rznEmQ4zQqu'
        '@1{2{dzj${C<JUdV9Ri{Jbo8oBuqx>cMKEIj%|liY*KCBwMTSL|cQ@KwGo~FGNQo<xdeO!0Cawu(N0=kqG;x+@Q6?YVw8oFU=ZZw'
        'gBt<&~-Io$<pQc`#UBWHGaB)J3G62&t#(h?O|hKWj2ots&G_ElFP&s#GQg~U$l)Xir*NfsYdZ_U*txgMNUQv)MWFh+fKgPfk%-'
        '&hr;z7l=gga{94GO$!AE`LziJqcD));ZyWILAiUe6&CnXP6s?g<(GoErbpI&I3@y=1(G|NKy(ufflMZ+p*+2O%PGXD3L<^yB7y4('
        'Y5@n#wat>-NXQAe*ztG3a;@*R-'
        'aFqG2!wvhzh~8w2^T8M4@8<fa_`l2nD&sxBtqa)0bjdO9_}kt>J<E@uwj%wq7w$WcN9)lqAorewyp%ZPCtT@B4h!f(SDT^7mhmCB'
        'e?1`lz#JZZW0_Ff)keDb-'
        '1IBFHS~SqoR#7&{|@<_rQgj`va@*heFBm%$9W{j&^nkg#5dHx<FMzh+d&7+_Z{B4a=(|$_mOuluC2%nTFaG2u7ft!7Cn^9_KG%;z'
        'qf(rrY)M{Y@kb8g~vC{(N37RMG{{hBn<aQk-rN2o9U#D=^)-'
        '5eF+wL7Pbh_{bmB*|3X8+7mst(B6#R~ph$^_%FGlGtxTagv>DIYj8S@~uKT&D4)s7$h!3Rsxu_|T3H3a$ga4C;@I`h0uHb5A9IJQ'
        'WwXgaTj?FWAT#tHHJ~F%)p!M85;PS^@-NnU-I=NdEAK(_$R$0vW4#(o|U>&@~pI!B=rm?F*s5c)w<s-'
        'ajG>&_B<OF`!%ug%u{F+cBhjR1b9x2g?RfX)j<zutx$R3Lf;tGEsT*JQ0dd860lXeTdoENRWd|+9GpVNY{pgrFd$9evMc#kFg-BY'
        'XZB+d%$QU4`e&0fL&kEDfNum6DdlcwlA_!0WtCPC*ljcYkE2a=PscV#7pmJkVrB>p;IV*Ul1iQ89iu|x}TLsqw-'
        'W3xY+?vp+$z<S+TO#^%F{~^^UZ~'
    ),
}

# Progress expression sprites per character: (0-30% low, 31-80% mid, 81-100% high).
# Characters not listed here automatically fall back to their default portrait in _ART.
_PROGRESS_ART: dict[str, tuple[str, str, str]] = {
    "bocchi": (
        (
        'c-rN?33OZObtYJjD|XW9nH+bg(>;BXN&57R=NzY<lSz7FXY5X861yEIaU921Y$uLgr7G8=TBK5`v`bWJqa=#dMvD8s1Kd}T1PKxZ'
        '_kG{@odiMb+grZ5|NkC9kfNxvyOOdysQUE)5X5`$yZ3(gyZ8U!<8#mb^FILm0*&WG-%EWV^_P~Km%eD5cAOY%8L#WA>y@1gE(tb3'
        '4h$<GS$Chatz*F<_0;#uZB^}k+vD3OrwwEOHSBXoKDBRu&$E3#_b>dR;vU4IJHGp0ZI9c&?p+gNeCy)4uqH?#T(L!CUIIp(kov3;'
        'yJ>V;A+>EoWP`o#vqS2)LmqbnOZ5328V*3*6#c$U-<WIFowPY<`Afqw!@qvo{{N-ozB9b>d(I_itba>bfQ5dtPGi^$*+{t7SwykQ'
        'EQwXykZTE4y$!P73b}y{V<3lbbV4>b=ruiO@7I|j)@;GAGs|Mbj)+z=!UTOEv!e?TEaHND*%P&FSpL0`<M||wPy9>3-e52UdB#3z'
        '{+!?Gzv$ocO4uX>dff~=NvhrwBpq!T-VIK|nSg6@lRe0{n>~;NgI>!f8qM^+iR@q^tc^BhkWKjS)>&n#lI&N$DG2&431dEhJ}zvF'
        'qHoPtVD2*iVW=Jcr}g=;U4Mrc|7T-<ZOKH_xPUdnqQL^O)*_&ON8&zhB!6ap-JoD78)!7T2yfap6UQ_=INoTc_e`FkUD#{zpWBqr'
        '8tHYT9cZB~dtFDIRlOw%x^+S9v?}~$lO*euJ$X7~`q%$wwLw@|Sit8$X<u=k$ByXmbnalQYzdOVCCLWDh%iGlVPa&1Fl-`x8x_9~'
        '44L7}e7wb}VA?|Ow|EuoP3pFV*~ZSX=lHjJVK112w~|PW*{X^5L-v-dEfA`=M4{g%Lm(fpii@^U+h6_M`}uSD1oI)y5e**!U1M3b'
        '{FZCkWyA{U6cb_GWEaumQSekbgZnM_U)9Gs-Y(Uz8ONx6V`4aa)U8(?Ze<YP%Pn>#KG^7R!>pY^{kaUF-2<tS_SMApPuxa!mvmML'
        'wOay~nGpc<geAPHs_N4}Z+V&LRKs2k8F*a%_VK@UjN4W)PVru66VU9Gxes%U>>)$t6~0xTb31hSU@Kd|N=84>DM4bkX!Y%4&z`rs'
        'm6%}pwski~Bo<eFG7ML8v7FUQ-{n<efDZ?cF}dCevD_kw{SFcAVZ#@GUbslr4!^L+4rYAi+Dm7?{Mui9@9$djYODHdyU-9-PPq6*'
        'iRViP=Xixn0)w!oEzhCNESEa@dmO)R2@@%8=!~kN98H>^#YCHza|>G4SZJf~W%##wl%d9h%s$&CVxwRZjhA!jy99^~`(`CSaGq;o'
        '`NjjW(k7wXEn>z0rJuK4Fh9KdxsB1a8^)5x;nJi+G!*LKShI3>n(dvEn<C0(bjgtDd?k|&QoBv%7u9b~E{?t2YJ<>jQ@ERO6$vMX'
        'd0S*T1`|xX_%qzO4cz>9r7j2625LTN_wwHj3|ZY)pH7CKxId7O!Sl9~CnUDNCemRBAN=K(|Hfh&RroZo)#&*PFN8h+Gv@c7FoYSN'
        'w=LOz;I(*b{8qv5U2|cuu@}}=(lJEy@KbqI+9+1v&V!#gStfsFT1FfvT!)zNxfGsgRbzqTLTa<Z-^=iKaDErrXS!wNy&8epY~r78'
        'DEz}PZB>1pJ|}cLAdY#I9J~*IiP^b_sOD-u)-^<eog&4cQ^_gKihgCEk&JE$Z8GDt&;N{b4)+DW+5ZlAa5`kr>5#6b3<e2A#~oEh'
        'l!T|DFSdd3VE*dld>|38NGoI*lk%GXjB6Gb=Ou}8PKTZ2&v9!P;4E6k<8PeCP8B8ZHc`?0Eh@*b7$EH<cGJ!$y}T~q__uoZ;@?Ma'
        'M^<Afwo!>8<1YT(1{9Y<n?sh__cb|7iIZ;ls?Fip#*IP4;Elii{TI*Cxv71OkGEC};19cWhn|bDlcFa&l}OS^qJ$oO8;lXf5EwU*'
        '?*{TH<8--={C~jB^*Qr>Pvx4*KMD`Y+ztvh63dU2Z`-d|AnB#+aMf-R-hNf*xOX{-hTKUw_j`8vCnP^`{3&iGQoB)jG?Lp;3}`CV'
        '|CL(8$?eZR%j|^?R)=#B!;N?Dct7{=UI_FqK6d<Bo|Sf_>-^vx<o9&gk}4mXOX{#vIKt0?=Q^%Sn6J7ywi4-kbdjbhUqtuKa-Ls#'
        '-sN_1?&?j#(p9yA;?s%HUP^?U<L}x1K8An0j}PXza;uALO!gT$G(WI7XqRCrTgAg~zK`LkMuo?koI(7#mStNd7l>qg0gX;UtlIHo'
        '&?|U0Jxdu85x)}P-j7>r@~sUwgZR^_%T9^E9BUgy>%$7j9DghKM|b5aVY$k&k(l=BkujOrik|yAZYPQPyh+W&jEkETKkU6%kDBm2'
        '6kSe(uhzmbXEgvi1jWx){5kIJZgqG#Z!x=WX=kvQHo*DcUbT&q^GV1%5sNj=G-Ub?p66Bk`3S}Y%TI3B$B?0?<DF-fIzCqXp;7c0'
        '%>FMB>(r6YZ@?q7zLv~-D$E9yb1DB?p^M0-b0$6_J%e5uowqBonAOMipTMvsJlby+V}ZTb#e6Y@510=&G9B-S_T6~&r8J@FVmfh='
        'YA4cBV(pHiYl8Tzqf>yd!HVTn!kqq}%Nm5~W+AtwXz)UNCK&@MM&urkr_a*&1oD7MjT6RiA;*Cxm(1#e{z&~=O-9Yfi@&Oe-3#_F'
        'b4T~Eyesp5R$$0(88W$E)uSA^bt^FEj}cx1YA&R~Q@75!gP(JUgt`mquvacB=N#}uhCT7VM80S#nnnJZ1T0t15^jl@h;K*cD|gU-'
        'rxIN^${;h|3C4h*p8FO2sm851okaVUu$eaj!}VO!yOg(^{3tk;h_%XT6r4}NSVE_2d#4gp#8>X}btN~cd_;aB!|26o#>iTK#K(+('
        'SQzIWNB`QdOE%F$_{%Ks2C=6@mfQ*lHEU|nc3q3vgcb<K9n=#3td8Z}LpJc%o1s1NfcS~&9J|unX=a+m&+{WFeGEi5Kuf$+8c~Lr'
        'e+<Lm13jFL+o(93fuZ<T;w_2uKEoaz%HX_DA*H8UYg0Rg+V>LBcw5WkjbUxLT8Qa_eoSckk$mhP+1bnEQJ{E}i4#ZfH(@5ZlYgGY'
        'B-utrD;-a>Zw)nTAGiPW{XTg6?N9r*JPX7@lyfBoe-;bgUHr#822t?h4Tz1z1)5=WMwD~TXLvLIm?z#ze~YxpI8-hdxCXRWtz#~&'
        'AAOIEi2TkO#2kx2+WQGed*>lA#Ck`5MV}CsoaZ_2z99Y*vj_3cSYjt~U%QK{cOKy356+=3EEi*OZ74mJgc)rg+?^C7;n|p{ePLAn'
        'K6<)Sz62fX6_IY^H9<4^f2+W1wN<R(Uwz#9H;{Y%Tdq2Wv*eOQS;d|W*(-DW&5N7Rp1jZfxId;I6DjR#?L_?3;6mQtU&p0yypCGp'
        'X8q-C=)<z0yOfFAOW81mm!dmDhom<m;4rMBKcxkl(<!7eC5k21r(jxV*XPl>i$Av|)mH*>dCi3!OlNeVF|w5RT8YDP@#}9O;lzDp'
        'UQ9yrsryKHF&upfZ5Sdgu#i2-YA{rvPlvm1i|2QaKXIC)aA~LF^KX3SX8?b${e9c+2ONJ^b9qDX_bB+UOe~-wBA5GjBVoK&FwV6+'
        '$B(udKe~amw<EDoJdMr5X*jCaAh9_U=4+(6r;>Y7d^H<p!zP*^*Q54Ek;2uCry2Hb!Y<w&!e0EDu4(h}c(GJ3qxM=J_iePw$apsz'
        'V`T&A%I-pIN-JVsk3!bl57Bt90-g73$!=b>-l@Q1&LG!Mymsi6M0@c9-uUdFeV6ysUwGm9j~jpMqUB9B2k*f@z(4KfjhIYt;r?Iq'
        'K{o7!FUN&x4C475;s(?GDqs+5|I*KU2Y%KQrd(NZHU*}HMywmQ&`dRS?afjpez@id!M#h|Hz+4?9-`4BVJ5Q=Ippv1pp2ce6=a`|'
        '#g=gsYYk>NIy~sl=|{u$LWP59zbtq3Q;j?v=r!?L&nK{bNB{lBf>0g!aca<=xvf8e#POG&@PGQh=5apU`gP8uRhKj2WqmJ>n+RLk'
        'GBj^KK<lGg(kwCr@_WfhU)1DQhQWrM<M%LCG>*lZWtid&sJN7?`2S(}^Y=s^2O_g6#Zk+(5){8lJUAg^CSw2vAEd(4YQa+N3LmS6'
        'HDtdVL$&oL+04UjJeAr76XkpsGn_A*T@uSF)#uX|>C}Jmpt<bO5k@+N4g3@IDFXaI)6xG~$u0;?@ADeKtL9)jefyRTbx|6w{~1@;'
        '6aR=z<FqK}H<Q+f8shr4$ZDz&1ci4<i}M^vx?`L8sO(ZIw(3`5F>Yg0JB-qcX^=>>icFighj2}Z-!q-dzlT02wJE+_^738OU8a0G'
        'MYf2jLTi!%_Fg}hn>Ml7um*F712uO_Fq+uH{he{-bVeVv?>*-Di_O9Qk=%Z-TKtV){FVR0Iq13Pe&OTPK$=L+FMG|N6_taez1n98'
        'U61vgTUfnh2rpLfXWEeP?YUove$tkPYX!<Vo17SV+<?M&?jimkFW~G~euS65@Ex4|%U5vw#VaVdlm^Y2IEAYiN3hzKFlJbB?7O91'
        '8xa01zsOYcSx8G|{`dxl5*mn$yhu5A2i<8V%v8={S-%2Xs~sZch{=*MiqS0PSm-;JwWEms_WP7WNY9cUmRL`(7gAq*BmT{E&wYiR'
        '|B>g8e6s36)u-v)f17^mx7pU?@$lyn7b1S^|N7N${<ftXzxq$nFACIQ9<!%1m;)%>C69u?F<*z(f=NYlQy#3nnok<r7R2Ak^08)u'
        'YT_~s5x0kZ@%woHcfX0KZ=XiWD>o4JgVT6;?l$hee;x0B_YEBR!@t6j&;BX$NQ*j1|I4gj)S+O_vFBqq4kTtD;`1)jJ6DgqgG*m~'
        '8JE9y6h}V)$9VCNzKMVQ!Z-2Km%oEkfB70xPQ_xratylbIiwAgKHWy~EUy36>#*zAxvhE3^+A|U>%!$PefM|(hnvSQ{gG$K#TdXV'
        'c_lv|^q*y8+kNkHqW{&uzHoNm{P#zigC(1g9g08vq?tt-Wl>r1Go8;g3Tgd{OX+aw%?fYOYu#l!SE>uDkHzBk|NJ$SoQQ{`W<&A6'
        '4l4PR6thBYZf|aEBL3oCod5Fok?_iO$OE(=#`6LEyQE+YNNp15of)dTzx&y*<K;j6F4B)bLLO=1+WazfncC1$RSRuuE+Q|6<E5|v'
        '0N?nXKgXMY{36U1OT2cN&mBb6_uiwrWrFwZL?fR+5N6ZbQS<V(iU1B@|D7*>X>(ysIZQwAyz@C^^%=SvIxcX$Le|`T6#T=+T&m%h'
        '1dD%$?~Te@*{|yU<t@}iXq4V3(++e#4c9f;u2|&Qvv_DAJ!mOj#OW`756yQ<IX5$2kqJk0=`w0EO0oYj+|h>_(kgb-4%apu`vZo^'
        '?9wme*599np`s4Wi8cIK8k5R#(1X|t1D*YN?b}Cj_sDs^R%?uEhK%D87)|NsJtu+rQV*ogJH;5ekhTWR4Cj^4e&&Ds((L#&J8@C;'
        'ifq1#58?s8IxBKM)L%cs`QA_LjI93|%eBP&60^PJQ+uE7gXl|Y;MzlAy=3C-&U-bOq}UDUiALgmf$ILg`}L@NFNJfpz<Lja(~@=q'
        '$zk_VswqKrVL40<&6pgS!1&Mz+8@_(J<D@z5OXN?Fg=%8yiu9aMmoMTxf-@*GYm1+SS_AIR%AT-`ufn((uUrSZcI;1!D_Jv?XY9n'
        'K^D~p?DtzA>PhcrVLY8R3EBE2JH@4p+EWR#{a!V;?pOUk42#eI+Hd~1xpD4-lIWKd-xoM0JPJg&_)mgA+j`esDXQ-aq4>8H)?&3}'
        'g8RMPru1T#^GDEhUCZBNyi`s3fN{-4&H%Ke%^ekM-1phf+oS7n|IN#YJbe|BC$AtiG7h;(Stv-)MdFDF{(EwOdk7w8H&>Mz65}7@'
        '{K>pw<X?)1JmQ8iuNG5zLohrnM{Y_c@-lN!n5jWVYzk6il8_Odgt81R20D6S-ZDcUTSCVnqK4viB((wK%>UbHf256lbvr2kafE>E'
        'A*@A|y~Hs1{ujUU!j{56660O&j{@f+g@wEyt^WtOXT>o7YoblC@csFC%t00u-LH$&!pr7Y*t{3(Pckju=0fSIIQaPdk{1<WIUL9K'
        '_y+W~bfP)3fZK`HNcoqOFwowM+0jW<=9QqfxC$MOtr#C3L*BzwtXD4b&x!OstTyr!H?OCRat>Q4pF#SWXl%D{z}8}co^YQ`??e2V'
        'NDL1QW1zbiwPiX~7MG(aBM)`uIuxYjAemxAlbVh6^U<(YtV183kLmmlbU!vyFo4I{<YN;$-+Uy1V##v9<{rc2@rCd|^*g;Bf0^)?'
        'pTz&7I#=~e>h}5nku?<oJGvIFZ>ry~<Xu5wJLirAx+ulBW!{VTDm4vhyuk<cSk4;ZK3l8$f5W{JSRFPL-$}xjW}0(L#ocV^3d)ff'
        '8H0-aQcRCeVQg>|byam}t!h9Q#Xm?|`Kd;;YGxI?>C70;=tl9?Ol+B!U^ZE>SigYSH*O>EdJ^<idf07t^b`KsNg2qAO-EW(9LkdO'
        'u(rC+<ICfwn*4Sm8m|{&Ji8Uc=|=R%G?V|ZKAaDwuiSw%s#ZkK2<*}IwH%Kv*B?Mu^R1|6T`>fIKi)m8hWcsze>hC@Dc^>BlJ>>='
        'o_wx7kb4(Kr_mNu!||5byn3gH_a<eki`beG7Q=D})nlw5Lpih|x||<=UvnoSesC7{h7D+Mrx4eVqNlYBZ3YwSDr=AuorwIjT(lZn'
        '(3zrxyM7z4@>RIY)*uatsJog6U1SmLZ9A}-HnB-{RSW6-^sspJw0A?3o`<+wkI-0A&ts{%wh`@yb_}!)psJ(_#ySIf+q&@h>>XtM'
        'I0E9J6HWJuF`cgTM!Rm8qy5c$Kw7ValrEU>83q_04TUw~vP||N_Tkt|K@BAFEuA9a^9t$1S82RV@37}z3z@?W9f#HkfwgUGV{0#}'
        'zAq}8lXmG<xS!3tk7xEMed2b{p1$y|J{Qn(tAwwAsJyFzV||DJZgoK^9=>)75ig#`nK$1<ZbmK|YV>HTA&zSA!ODtK>S=DKpyYfS'
        'ESgD7vO4u#Dq0fi0SbjR!v;3=YgnsWg0t6&nuH4C^=)i#nxQMKM0$8EGH%5pCn*!<#QQZx6)@=ZXsFg>l=6Gd;|%B{OZfEzg=gc)'
        '&Q`1y%|rVS7a=9KL44dSA+Zy-2c~Y;hq&_ES+;5$f*?qH@E3zR^x%gFZyZ+J9`NA2Zy?R--X`B?Y{PVqn(qU-w;{I*>*Whv=g6Tw'
        'n$SUcmi5@gRyRtnq++{i7F)xs{P$Nk*3i~uf?iikd{cv(%4)(zS%4r?nUi)o9ygC(LiDk4lwHe4ZA1a=-P^Es?7-G-<Ct$Xtixhh'
        'hpV6RLfZ<`h}#zC7Zj-=__4XZfrXiQOcJMAw{{evu0B>x)9?(r;p}su{-zc--3GFLbQ!jXb&wNUAwFu75ZeyxePhq(jvV>axxcwQ'
        'Q>Llr{3G~<ApR^5$VwiNI2SRE!fGTpf3Dcdi%fcbkKVcOHG40<{pSxp{VdJn+xC55wV%lA4Hf?Y|I{Ruz{}@$nJ)AzgJbSfhZ+OK'
        '*>0l)#aGhc>vO}>x`~aJMYtCoknKcib{`zuc6e=cz&0NiduNe!IvNd$I!u%g!aw4Ix8DwX%Lb$=KQ`J|VeX>(ZC%Dz+bZls7Fg)D'
        'd&CJ#uNejL`50~PV^!*t`d^aZwYuS+v``MGV_T;5Qa*y{qgN6852s;yr~^_uA;mO7dSsLk-wAJAw?T8Q=|5H9>-V02HAXhoH7h=%'
        '+8~I(5X{HmT;WrDWF9qZgghK8j_OuT>n|UccS+B_$9>-ul6M6q-h6H!Y91CUYe_iHeg$)me_$y5!*Z|9u#M_F8u<Htu#w-odR^G*'
        '+#&5^rm+b#VQTH(gqv_)s++@B`#RX#X~qrGqJV+ocC56`!aBVL`wHdT?n!<gOWhO1X%?*Z&%n8AgLz1aEzcThuWbPW4RM>C((Hps'
        'L)s*LwoEx{l{D1~)qqwRD<ey&FRMl2nJB`(9a6jra;yo`!zLMV?Qo_HjJ^FQuSXT%8$r@dqx6kGev9hr9@PfollTXQZ?{j(F?6ZJ'
        '$?G-Pmv%Z1#ovW@g1RT*`+{2cu56<IL8;PnQ|G}I|M&C!8}NPpoOJ$H%_?e`?i`WfAnaWO6!#;f<;MhgM<|_*)0m)8os_swvg>2S'
        'O~TGj$;~5Rykh`s(+ij%9EZo_LBFX>J&p}{-5$*MjzRGIVcRhC8aMb*`B`R~*(dW6h+&!cPj+LZEIbbWXv!@~?SwyRq3CA#@9HH~'
        '?x5~e=G05yymRe~pFfE&e*UKP!XLbap}vuz4T3q~Y504wXWarEBG*udu6Og|c(CT$hyU#G6x!lzdEG0qH3<Rk;rRQ5eM%l1l%H42'
        '=FsqnavhbAu0c0p?uCDhzIdE49wY203Fmowz9vE-%&ERVFqLhSe)Rc#815NR;FXo**_>U0-{(hgedJH@kVIu2U+KdX*qGiW{*g)l'
        'gY>93s$PPDPP)n4_?hRA{?V6z?=gP=b05fG`rI3M>pMp=JvO0y$3ZsOkH06>26T{iNYB9k#D4rGzv3@_#x4wIwk!RC4$m(41o%ho'
        'Q*!^O&&+B@U`nsy*8usKJdhUXoEHSh%M>H40)K!1V`F6%^|=KwQ7urPUyQbDrt57Azc}1X2XfrlR`dyqFaLzt2k>W)x~xJh-=rAL'
        '=;irWj&6c4nhLT8HylNC_@n>hhwjh)){pSoU%rCMh`Z=cNx+@s?_qg<S+#+5IQ~z>z+V3ku5%0E@4?$o!{1n-!$RR0=O6hA{Ka68'
        'SYmNO_|FuMV$jsB#H&x_^Y${ELr~+%Vm4!_vkSfL?HK9mL8sn;iU)~UHTJ_dya;>G6voSqD2|H9Ku7n%IFcP?NmlJ5@?87j@K-+9'
        '(a?;Z^GQI?0HlN#;{OH+X%yh~q%mr2IQg}s$h{nf!K@^7rpBQsI|;31gQ!#Iu)3t^<p95ZDEytf_=jrI5dS}`)^)r13(B$PN2S2d'
        '<{Nw2JeF6<zdQ%*;xG3Q4(xqqrtBVcG`Fhfs}#_ZtbA8%Z3D^}u0?g2u4%`Rwg!WFRisZy<1CQBPtta7n*=}Q)WvPor{wdP=xb_0'
        'O?Dyb^GYy2Fm!OgllV!N4-bmK&soh;eTwR?>^?|IgnzUFV$mYxdOO8{2bphPk@XL5p*i*un&YC;mh>3?d8ue88$_SKgzb%O@V<m!'
        '-qk@*!{4=we^76(dTz6pCi(p^4YqZJ#*?hp7!I=)F|S@B5+Wb#_9^&xhUy+cslTXv6ubSr$Jm|Gh7MC}h@Yx8TyqPI$r{3zT}Mp^'
        'G)L#UK-)z+z=<u&%j8!RYh;5h$P<*5XU&vMoS4>`Fjm?C=g<<|^nP_hCOQm8O!p0;rHbl_f)dP5PJMV1Vs$O~MA4N85EF^})7l}%'
        'wL+@dfv9KKN{P_E8wt&oGw4is3{zYT+7jbnqA^{eLDt!m=+L()=jW52iofjH^?g26?5(5gU&a1#4SYwy_f<VTTH6loE8*O)rB1KH'
        'J&b2~-c_+z@t1m(xv4=-FUCejgZQ(D+vP$jaSRrzE}B?}G`b3Tj5PizJs(@=_+x54h(D&3Ay1MWmI;#;BG5Uir{`^u=ger!D8^)I'
        'Bi6gdV0xH=n}6~5(B6;5j&+CQdsrNZY7VGK%*I+|1(4MRA$<sPGjXWi$@`-9S2B@v_HA?}KZcR;XV~{-ro#9*5{cJt!0YlU`Xsat'
        'cnbcqldq#?Kzwqts_N6;E%z)KWqNq+CaFW-Q+KI#Z|(g|)Lu?gv`>d`xAqF+ug*^e@E=q09~<3st`q%3=*cM~e|B)}F}_YdPGg+#'
        'rY+|kj{mCqd;{|ICLhwIGURE}o6Ih>#R|pDGTCH-@V5BTnVgU8AHEB1R15@`4-UaUkb_%m3>XimcqG2`7gO=kLijWO@1R({SBK2w'
        '$Iz1;hvxWb;+=T(q{ZRUyYFG0bg+_xpN&6TGb_1Cxmg9yKaOQbIR9lASzte3h2YP$g~#eb;n|01dsM}BeNcOLhUVQ+{6&ucKwftc'
        'e?d@)th2Ehb2Y?C3l;_QNfq-6#ph+__uTi_lw82^-%^Kao9Q(^<Y|hTi531kGJRf}T!pk`LDiM}$o%mcOpT5Q>))s4ZqA3TT^PEN'
        '59AI(tf%_Cnd&xnU2-SMh=dNL9D4&}xmjo--yh6Q$Ac5cF{El?Ru4Z>2Yc1}R~?d@hD+kcp6!_mA2N;oe}0D`@&1m7_jwM)KhX0T'
        'ZyiMKl{5^enpFJV>UzMCwIKoi=^;CJEBN>4KZ$=;VF_l4%P_ygF~bC5I!@T~I9O3|XEtFtPpzqAm17-<g8=@RT2aS3w~fSNX4#5m'
        'eFvhx^%CXy`aORBH2-fduED~cVxW8ha=XOV;VRcS5&o;1DLnkqQRpIWVu1WU<IE}O%c_F<pUH^>`w(Kt@To1ib!Q{<{kefT<ti?x'
        '^d$Bn_;X#wbZ15dI%6u(mt<6HU$26Hr#eT~B^`)=Unu^51%GXNHYRnHv*xXoXPLh<{5KW<A754ce@gLld5XATdYKP-W;KXEiv{p_'
        'P+v1n;(Ww<MP!3T3zB|#9E0s$d;I*szL4NY$(2|Lr2pBPFh1AG)}*ktja@RfO6L&v(woSOO+eW9UW6t=nGzHQQRxF6gulY)7Q&LP'
        'AK#XI*cP4Q%v%5af8z67UiCT__W{_4@()34S>HzU<5EoK_FyQjLz&-Y*8z2~>xsPTTG$Z&55+(CN&h!g>M&Q^#`#+2d>`N+!fk@^'
        'o@D;Ksrdio5@EZ{{Xf7rd*Wcqymt`(;uw9$stpA<?(?2>K<7M>d)4F7<rEY5Q~g!BLU~PA*Vai&Z<ozgYsOKMs>RN>756XR#_Hng'
        '9{l&%zz<RFUA{*Deul=c!OFLvS?OL0uB#@6DZ`~+Q{g!n{{Z*&=vy(9*MnKArA9Kll<SDv+z{IY3_Ua{{r}F8-UD0D%J3)H`$PDj'
        'A1^&ddipV}(GgGBxc~3Lf0E(98svTUGoG6XSDD#khQ$Qgf#rmmz4%K^r?U69JeaOB!cbiPRPGOGfi}uT4Hx2p;wgyC_gRUz5C8SD'
        'Ip}iBg7f!zNm=Oc>{H^3)kO#4FW}D)>-`6@KLmeXPp~zfaa#D=UFc1r8Y!(!?fVn{t$sAJ^|BoyeNVnVhx}jdKMdyX>Yo4yI2{h?'
        'qSF-qA+DFl1N^h0+G1VJz3aie8^oB|X~D{KH+wEmZ!5UZSx5&t;Tc&$XHGe)vo!GeeFySR5PPb7vyWZ|3PvH6%qr_51M4jq{w${H'
        'TsJEh(N=2=>L^w>R~J^Gy|FcD19_KwM74MMO?4jq`M`Yoo?7=A_y>4@i}Y3LjU;}rq?YJ9^rtkd^Nw!Lk7bwAAo6Sf_vYaM{zHWS'
        '$nfwJ^;c(;39acxzy|GX)}m;BhVvYaS*pLdkE=XGTqF^<OEYAHbq}oVBd~T5xoy(#E|Tut@WIwULpiDlwW)dNHMQ|}ki4%Y7ix=k'
        'eIp8vT|*!1I~0y9Yp)K%pU!oua1xEBHNhAT*uhxSg!(GIs)3~a`2Y1`_cqvrzxyfvPc?<t?S+o&o37MG3}v(v|8y$+&#w3E@FVG+'
        'NVwUxk8B-8NFPq>RPgUgHes-DK+V7YJvcO!RiZp95$nx^@Qp0NOBn8Sj=<SFN!&zQeudRo+uYZ&M)<6{FkRb$qI<EZew>Dpie{|$'
        'PN2U?k4mb87iVVot-0FmGbp_e@LXG(n2FA-=`hFXQTFz2eoda#rL4&ftSe>b!+W^oI@5W>FqPK@eV=__AcmSLE)3Q6yY=rb|9s<r'
        '6#u}S3wsPUcO&U!1SWENch|g8o{c?v9rl_{bxq-JAC9jZB>aby+wthiO@7|NdS8-)J~T5vfd*|ETF8%D%c@bCosW|E6tpE|VY#sf'
        '&cS(Dy2deDW`H3f2Teuge14I<5QD9qFzF~JP3^(l&ig(gejeKA9~&A$_Js(H-J&|HY96zsHw|o!4A;|vwZ1avPi5}Z%X8S2W(a-F'
        '9lJ5C*3<zT7;74-rfFB=z{B5U_Zs?}!|`YJ*oVNM_aBt~477BiJFcD|ugKPz(>DEw*RYf`uy-z)&A+hc^!7^O7~=l+O++8R41JYu'
        'k52|LJLs`YzHBV5;C5*#*P(~_%3|L7Q2jKHLx>HwcPuC)dzPQN2WJZ9ucA@N+7V1$&qv!`oyw<5&gEOu*Ufj!u~ogw*BcFGbzz{h'
        '=L!5--VO96t2E^p>g-3rW39{PuN;cM^BMU2_Rjk<pIVxlM@w8aKR%JI`=Q<Cor*zsthxrh%@@?70qwA;9Y_1cWO%ZBp?UQx9-O?4'
        'c2nz~mJ{P8Ii!btSid0Dx7l+^9lJcU`*VlONxWSJ?ddz1x=s4Bcml|$`j(Cb#giDjmaE)rWkAKBt!-p6KtIksb`R^i6^?&*QZuGU'
        'Ce(fIVjmcR`G=x3t+>5Rxys^;V%H5Ewg&4b!5`|p`_|ef^pBMFg}lE{TBqv17WH=v6-^ql7J}nXoVroAfU0-y0~#XIq7iIAszdP`'
        'HxT{qCFm=v;q<seTaoIVlo;&g2k@1i(Z>n>nce9?b6E`vE<|DAdKO_$2Uke@*AO8Vj6q20gqYrsfe$h<lA-1^zSdD)Gf=yZ<d?3('
        '+GycD+$Qq5wUyPqeeDqZS?`&x%woB+C?U7*!>qkh_~#G}<l8r=M*H!3eW<vXO?k=3a}&EJw=Jh0RS)x&b?B@H4#l5*$x^k3iZ|~9'
        'nLY3)wemS8W(!-i9{P8pkaqkk%G2^NGd=x88+JdJKMVV9iv{|;A{3sD!qD{`NK~_+WCSwRfXwzAk7}VmAB)OcNvMs<M%0hq!+h?T'
        'vWB&T<t#ss<B8NZ<Xn#<{I_`ytBWm#)8*K^zkTa~DEBII%OkB$)_4EsXW2lsi?Zb2mxFyFb2t0&53D_@O)P+2udLx`_xWi`*P$V='
        'l4`_J<vi5u(`EG<Ft@>qQigwOC*&l`VM*kBiS2BS8Rr5dw_x&07OLO7i^A&<QJYhMfvz5Gg>ZdfUR@5+HJq<V3rei_MgPrD&7k1?'
        'Jxt!GI!Q|hQa%njzZX(2+fP55FD0NNJ_}2WOMKZHKbO2REEmkG_%pr9?xR38O+p3g=w~}M8+<OQCZU+`BjEc7;jiRLh5KC__PY32'
        'U;V|y@K+k~5am!EbO`=|TDVhZ#6(t)avdT0dF8`gzQ(ELL6y>%Zu2SFxB9t#*m}g0x9&k?YdhHbf&|KciDZXFvO|0ey+<*@_&B!@'
        'zC<JDZxz6JCI;H~ZbK6mg}IJFNZT$5Yda8DED%<yW?QxK9;duWucud8vPF%i6zj315%o)u@&_R1_dqTnVksO#<%LJQ-U!;0@in=t'
        'j_QvccCQu2ot?^hf!XXqbk<O9QrZZQ$%*aSH8d(~uejcMf_p-HKYn%16kq3K{pw-)w>qQHtlCZx+5KePA-H=(Y_ZS(SEd)Czgxh2'
        'J51+P#}vZj_o6H+7e02+H}$$uc0CWje^`ePx>K<b;+nb7i*YRg*+5QEZNavQZIH+|VC(R6$%tC|^1@MAVjG}2aUJ69y3%`NW1eD<'
        'jYZ;yr5&ots806ys6I7d{!s<wifQ5;BJEPrIE91IACKbeJ_G$8j-MJx6>%DP*}ZHS|Mw{C;@P$GcDo&Q$yC?(OBl}V!ccqff%wb&'
        '*I@19&w84F^Nf4T{qOfK->h((?TSmVbt!K7P#wzZF_vq}$>+VTR(}0SU9!@L?XGV@U%ZjWg~acdAt*Hhom=h2H1wW`!_EW3A!`s~'
        '0_mTmHieH;yCIPcB=$U|8**9?B(j5$(Ze;0{?cPu`$&5%Y(btStQR(vu}HP>61fn2&nr;=n1TLs9052EdwMelZs(#bJRW&*$$Z_A'
        'qEU8pw4Z7S-D9f1*)>kR62Bg1I%g235~a?njMngTX^0^n+TK1e_a3<Z%@eGDzwu%2?RV^3KRn;l&?>6)?J~c%@u_uy%0bo57|Uwo'
        '+Mq6_0v@l2=VtAVB#0dz;!IJw9)Q&^l+PM&7o#!10u_(4F!lkR7t0m7<ZM)%*&|7Rr;~qW4M1Y+Zy5fBy~Nh{md_Gz$6%w4zGTrx'
        '_!Czw5Ek=hiUZ=Gg>?w?D-gV12$G1DtM`y}`WDhI+(Ai74m^RH?|`Cs+iZqDrkrCelAjAbK9ojg!|U_Hy0ZgAd?oxH4(O7!d+Of('
        'ye|s~y&fYJ|G$0){=s`=fA&}Y?Vsg6PV2UAsrS=U=gOX@gX|VNN^hkS2T3S?m{0y;QLf#h`ona;lKYZK`jpR65_CNj7bCrc{4)jj'
        'lQ4267qd4DQA|3e=x#g;-VVpoZOWVZBsSRn0JNi!vbr%FRe`J@pM|A+RGBNA-BfsIk@ear{wOCv+V$z#@hQZFML<h>ie1aca&(~Q'
        'x?3|SpPwF`Kx;w+WOiBCB+wXBh3R2M<4+EaqA%No@%(NKK81Ti^DfoAyX#IqJpO#Wvmq??m(=H<xqI||TYF`rEU;_LlzVRQwK{?I'
        '=b?GHCc7Bx6_j_=>R{g3)hd;#1z0E<<*^|$ElO}M7fzxszl_JfNTVjR2<3@6*s&{XsumU(p}m&?{po0|M%SX3_^S9sB$^*+k$>qf'
        '{A^Baj<BC!hd8wi&*&U>24}D|F@wRrel+UzsMHjrzEX$H)%6dx=BKm18Kc@>zTUAT*??BPF~~8U^(Ktvbf7V{0)D@6pymnGy+iE-'
        'm>-!_ewSUJ{vq)<7<R7(_&3k}@)yFtciiYRu1kHfb#l(NSWFI#1+TYcb_m2lpeMaLxrFiyap*|VVSQyicy1n#m$1x$rD=_8XSt6w'
        'sL@8+FaN-KkWhW!r86Pz{Rj+cj4+#)U`(t;`h`f;CzU{-poRW%CUg&yQJtklT}dTh!_KaCS)O0y{I_R4)>CS=K&`CLE`zVvfxi59'
        '=nJa$%ulqHG@|ZK9%e@-gL9O7@mKPo;PFF~oCB}jv#VQn^Y4e^f2-c})jLNnY&grvhHXxn-!HFv5v8YNP@a$jhfP_m!q=^l?+5&U'
        'sI?DG1v*5&b^(*a${e?#_M^7V+t3g{?U*)rY|8@@;iiGp=?K~>$fqhNuuDs@O=FQQKxAYh!#_^BWXc2Y=nj07R(O}~klau289l3a'
        '5uks8@<Lr)0Xk9*FqGA*zbgj&MyaRo^7~5d`OZDQuY9)8)PwfG+8;G<if&0z*ED?lF#Kl=H{KR|q|S~9br^o!#IB(e#rkzf2I5!J'
        'yvXav$h9n_k^bvwXxZ&+F|MP-smdv(f?L8^-!S>#Qt(&<@x8raMqy+ImUUAc&z{U?j1P_+Iv2~<5qOtu@Xxp)E|6wfWoyU1kX=HM'
        'w}XA2klxR;FyCJ%FU&3A`kUu4+C30re|4_U)QQYHaeMs!3C+*vTO<^w=D}@sDQkZi_AZ6D{dTX_vFP|O>YU4gH5ltFtx|1Xb}CMS'
        '(JM>rK1B7~kZJf*yCB3jQnDPv&ciB%fBOw+?k8isUzx|UZdy^Rt=x0op|xS)TpXmMi(<3Tm{^77>M7LalpKnGz(1LPDgG$$U#j+z'
        'JRA-OEEdb2V^NM>f_Z%tbK{g>wk&G@W1sJ<>tKheE^Mx9RIk}#^^?+nm>w86FB!*w_gVc1Ys0#bc`QQm>MW4-bSw=22C6X&=iq--'
        'Pc@Mda%u;bZxzCHI~|smSrn3<uFWk&y|x;oJ<6Pxz}D1?A)0uf4fxyvX^6UvQp8-k4Xe72`9rT){)jMtRxdTw7JY3!=rVQencofQ'
        'eZFp(p68Q(aF`vtYYyq(4yu{2e(TNK4Bzhf?q58N_jBI5kL5HfxSNP$YY6)~($uwP_+qIReWZsJ(?GRR2PQ72qxM=N@i7J1lpQP8'
        'eMllrBC_KWcQxsr_>}kcO4NtXM>T;c;b-A-5N8FBcWrSM4Hb1y;2-e)seuX97FMglO7UcMpx{o5G?ro_9^alcXSV;Z`{#T2KSrVm'
        '-v%$FDk5jyCjVPEV$m%8Q8kds|Hb>X|HL+oo=ZjRLoMWSvh}!)_`DCzW%Ya4n+l3=Jk<t20Z0EV*u?Mkqdd1n>Geyy*IRR2&_}e%'
        'x!7J-*0n55%_IAC1eRF6PPEO|Pgu31XF{(fJ&^y6^o2U|`x^S5D$<WN7WfmpAVrd09}@oT9{jPSk<X-{JGPXxB=N?C6P5Qfu{OWP'
        'k3$Y!^LR)c{JcCu=M*ccUa^^N!S%?&YoEvFP@Yq)tQoCtg!avwa6BRnRk{G7&Q7`1EqhC*riYJ&eTv7xQ|<{g`_KSS;R44Um0OU?'
        'H{p$>dN7jwKa%)|ws_o(kyDB2dQAHpcVk;WhLX74(7EPA@!uZ@hsFNS3ikx+s^;1zOphq**!lHhK4pHcoHWGd(iYd|x?>T<(d_`$'
        '_ufa8FKehKuicW^{dFBV-G6%6J>>eX6~J9M4^(gSA>>ZOf4dse-C78DY9O$A(dZ@&zZZ|@NWy$pLPK;RCVM6n-)FU+e_wx2JlqC9'
        'dk)X$l)QY6N2s>s>s|Y(w%0d@Xl@znRDY-5OGeR+c=W$dIWfJ9=Sex5_#(0ve(fCjzen~J&o`lP`q$atf_hpG;MdmZh<hqGIS+Z`'
        'dmx5a681XyZ&ky8hibxyjTk+dh`MV@kh<28b1Pn%3--!SUn_k`90c^mCe_P!tL>lL=~cZZ@cUONxC)r*AIC)7KrojECgFBAc2KEN'
        '*1QQWMd0M#OGNfRoPjlput_GJa-VpI@}x{#>25W=2|WV4m%AgqC+S(WuT-`Mxq@;p`+H4f1MfYff`51wgqv(s08x4@oXdj#gGBTv'
        'R-mP_34y-Q6Zr3ogM(rr5ZlI@2HrFHr{*Gtwcz&cdC%|i!BAWW!J}a6G~2N_Fs&SmsxA4oMD)BkqX0gKkMqvz+zJx^;S|8uPdskq'
        '`B940K_uJ-@>MxP2Tx=@q{=lBH5+iIwEn(wFXw}60GZ)mwhC0NLMmQ^CtL@Ka2Ib>K)O*5k?@!9RKr8toR_a)ML!JBwnw?|w)Yup'
        'c7=mEDS&@%sSZ14%M*3mM`jE4do1f_;*1skz4lEDJWe;)?|u4q@@b_vZKXP^O}(x?a2;cy$5O4Sz{<38jicsn66P*tk>9rx_BxJ@'
        '5MB=HRwX3zS+@0FFO^V9oKkBxB4_a5AId-Fq+v=|x$g_vlkk2}MwnN@f2|C{wNePz%iw2!GvR>&B|p4`q2|G0KaQ=Nej)}Ah=ct$'
        'kd^Wr)dl5*g=f!tj*k-m;C%e*CbkyWc~8Vb&%NqCt!vwu?H+~b72t7rusAjs%(J2Rx7W8~vTuy+xPz>hFOwc`g><i$e7%~uq5^Vw'
        'HCEn9z|65|;BJj1-PXz8xE>?v&VT)^`xkq%#vqpv2UKprm(&B_m16j>m&1Rx1pW_->2;A}2ilMIdJ$4zJdc9tRMG^~!8LLGUWinC'
        'OCHvn3z@S#zy^W)=CFFXJip|Ly8fWL?WY}qJhQXB1-HeyuSuumUAA6R7Ix>aIQA<3fqPrCI;*3h19eFSn7xn=#1Ti|C0{2@7&f?3'
        'iNzCf(0t=9;7*Nz2aT}5uZ`r`KcoI_IGsYgL;ACP9o~nn@P-lo*DAOjeDvHKRs=8Ez<;d-AYFur8jQUgkAkBgApi11v{yG#9&-nE'
        '1e?d_^97;0Xulm8-&!2d6;+1JgX5{=r?!FGt8;8x$(NOWA&)(AckVZM55tf(mcjcQdX@LxRyWeFMWf^W#~gc!ct^ZN+)UgcTqWNm'
        'KNUVGMe0{ym24L^e%z~r{c_2mqWcfO&riiE(lP~vf5|Gmcj^iELh}1E!o38Z%PRh1h49fnMD{ljh~My_o@-L;)gqXV-GlbTEmS4t'
        'VP<$Hs2e!XdnDx^p&|2Uf%;{0c@u_8{Vv}gg8xT8*r5>TY%Oi@{2R~-66wqJ$z@nqEs8Ay^MCY6KX(`QTjc9;O-jC{+$a!7h#!=|'
        'd$|a>S&P)Ky^g`x?~{+#!WmZRU3xq7H=e~m)u$35Yvv&rF2Q|+^v(x`9COd50vcLAynK)bxLgR4*_(2MpKJlrx`?HE<3Sy!&ZeT|'
        'wHwH}7=^|n9o7~@=AV4(9GZI13-(~WMN^$IxMo}aXTqM@+HG_4esNd15!;KK>b!;o!6{&8$&3lpfWrM=g;)6+iI{AxUd^NPCH#r^'
        'SzeR~3qQl^Vu6J4S`>WiL|^?6E;WPcAIh0qXS9F9@js$@s{YJ+?Uv}zoq?RU0M`}bee!?r<pOvw681FQ7xQVW;m_IdT`J<S#_Yi2'
        'L7>5V6>RPxt{G19k=~QBC^&WldDmjlQD=h7uJV%@at(3!FuI#M)cX;r94zgQj|_A5x;Nh2Cl1=2Tt!c1E0#tVI0v~l9atTl$HvH#'
        '!Z~cs@6a6VYc~FSqKdz<paw(l$MbU(Zdda2_7g`7gum}%fq)x2!Yt=q=Y`z=&Nv#8HLzaDSMG-x_VoL)#(n1ud|6YFvu5GENI5r5'
        '#h&^9ISqVg^WZ&CHaM3LAH8Ppc`s<;XYoLv6(}z-TTASi?oh2jv4D6J9j6JF@Denic!->L!%>;0fpy!)=W3K|PuqjNYgz5z1=eu{'
        'Z1KeUrVoMl6Q2`9uH9#sxmjFT9-hZi-wfCGewz=DWh)l@XW-rOkbPD#*F`$e>Q&}k)q7kIQA{+x6~%jDewKHym(uwY_Jo7?0^xsM'
        'M;a*Rc*T)p|H1o#Mr1XU?R;*Q`gdHOihtUXOLyhGCHPZEW&1huZ{jldMFo2c`SM(35zH5Ju@zp7jca6=n`OjPrBo+Sj<{B&<O>=i'
        'vjgKq`ngDTh{XDKF$Str*cvwzM$V-m??w#i9<{HcYr_1*d~i-PG*8O`tr{|d8YT3-0M^g=Tqynw<K@9Q?96S!@9-;njonYm=H<Q~'
        'z?<i1_3sO@pD&Luqx6k%IwvE9TNR2fXZnyh*?*x>z|}G=pNRfDKBsaqeFpa$U^|yzqV#^A&Oc~!|E8Eb?-P?pVLhEEdoLElb)J0t'
        'tQJdmiclGu3e&}Sblk~8)BS81qq1PUk%HC-x#$i{f%{w@#SG<V;w%=AOt*?W9;k+6`j~2R`7!0|jBZq4ih<p%=)fv%In|P@yFDcD'
        'A)56mBUoR5$j=AAJFuT8CXN+<x34;he;mp&xs*I?+i*hrb~x7_tjECkhiOEnO}xba{)>5-di(DG%P=*cPA*~i+t1~7EBDfS`u)%c'
        '!ZLrupEY5XlSW`UktutL-(3_3Zu0+~v)PzF9*4R2k}!E99&;xWF!5Fl7LF%i?o=|p7st6tpm^~UXR%zwVp1SYz~YnjE|^x39@Rmn'
        '7-07n*;4!E`AIogojm~m{lkC2I1Jy=vHyG6@(rtxuyta4b_XlN>zL_W#z^BlhUyp4SvrNroFUYwj-WWIf!FzbJ-9=LNTcxmNM3Wv'
        'cXb?prpw)zw6a7x(RMb&+VP`P|AAq;d@}AP?&{$<o4agyAxx>kp3;9FKBD=Qm^nFx<S}f&ldj-TzV9TzcG2*j&4>34`S=;a_e?&G'
        'JP7ojK=$#o{BT~w^8z0i6^+Dfz+-_piRCKsK5<ce3+hkDU~|c=-e;kObh#bsJ*9v0u^;P0KFjS(*iW_1p&`8&4VeR|%NT$@V;F|)'
        'F*M{%p(%e3&6+tFHPdL$pF-IKBV6k)MT6Rv9=n$69oLOwR^xL0=et@=_-iCky|j5Mxif(A?0eCFhww@`&*#_|jz0R2&(fem`nVBk'
        'GuS?!A-T>I_GdLT@|pdpj?0GqR2H14$sVV3;iT8D)7fy79lYl#_mHi)jn1<CtW|74Imu6U;Bmlm0>vw0TcJPmm~{U(KNrF7-}U>S'
        'X6%oXL-AL9zahJo<J?lT1Y`aT8gr*mpT%r2fTkSEuXzJ#DIUduZU(EvTMG8%_mWMyzPd6h9otv6KvW&?$uRuAm$d?JR$=XA!Uq97'
        'r{8(-2c9d0*ZEv&>4!1D8~V4@4tlr}`f`!I2=hDXqKo|4L4NKad>v<0yx-5Ek;}L4(>dyE8e|hEz3(QwDEJfZ=gI$>K4Myx^)6VA'
        '$a>f@&8R;ci_H}U|2=<0kDcdFYljapn4MXkp6Z-MQ+5w}tEVvBFo)T$72=>x?9AKX*>Vxb2+Fa^YTj1w(IZ-wd%HEnYZd(O*HI3x'
        'gqL!i=Yv9tVLfpy;tK&hhu*mMoAyhY9?zK^%>8xv|NSidt<g;vk+T5vTj_#>`90xpJHz}v2VTP2sp9Vp;I2OR(9gxQ1tL9{J*V?{'
        'EHE2*iIW2O`>#=rLV5wwM%15tgw^SFwRa~Uh(CYs`G{@cQ8`H5y_Z68NC;iC$$N^jLm3=@O2gugpj_8=HyKOpZ?!$FSMa}HDvIHi'
        '^7^^tarQT=0vuCv^yvSxb1{8QI-iH-?>%@X{*L>NUq!|wEbrz@Hu85H^L2`Y<<}o$=m$4Ax7**#f#ZF$2@U5dhCON0<4NfJ-Zip8'
        'A&&(&)e5XmQ1B-^Fl|OL%JeeRZPl+wV3xEW*Dele?=?5>UF;7UKe^9`+-oZE{VrJ<&XA$Lr`!`v-W@9Tq4?+Aio@*bRPv>I_->cO'
        'eZ52kaqIf|_*X*fERE*KC+(NA7o2A^y#3z_`}Jq>|3X;Ke-sn?ypA&ku$@eo?WZy+ziQES^bX?x^kv{&5#<2p^LdKzpUS43oI~|S'
        'qVM?Uzn)}0nIka0>N=Yz2k>Vc#CjLL4@eV*mlOU?sC(-k=7#1~{MGZ^XM?BN<frlZXMOkXz1ZZv&ja@c+lPN%L?UL-F#PrK-YJz3'
        'RR!~v<i)DD-)4U|{u5!Uj~l{Xc;0p~eZ_G;bK7!D^Q(vHAJs0u;ErwUldkHpb3943zL&u@&+v~Q;l%HJAG5DKCT=O<G2rC>pDlaI'
        '|LvzVZk}&mOS+58RdBzbE4a^Ok#^03hhmTSD_C!k;s4NpmXonq99&TN$F82I>%-aMBOm*HegAMM$H<0cQSxt9VgY8Ujzl!&-@9d^'
        'KdMw7KYRDPfgVo)V}l{=dF#cLdGB?NXnB<N`NQ}pus+Kj+wu^1Te1CCl3;l^jdE%pMqiG_$uFHl&R<-De7*=fC$r&TJjC!P{@*^4'
        '<L)?H^lvqPe(v8{PUg6LXYyp{`&qK<Y!2rkH{s9glN%+Jv+B|MUMv<u@pq`_>N*6Qj}mA1llLDy2=@T?U{ljH0{GXam8kgFN}!r%'
        '<7#4C=-gree-;OpOR1KHa}Vx3tN#7}0qNqm^#'
    ),
        (
        'c-rN?2Y6i9buBC@ietxdi%T5)xyi8;%l~tn#ExIuFFz-a6U&wyS(2?TQ4%{vQldz)f}J4IN%Y=327NGn&^rl|08t5o00E*5FzD0n'
        'oxA?M&z%9mrb63)lK1$1M>7EK+_`t{z1LoQpL4G6yYD~uAAtL5{2q-5`Ssn74X|1tY-l+DIjvUv@buN|55wj1k8gE#bv<0y-u~tK'
        '`ks%y%XdA%-;<x8&);+ZegBvKTZQ>;cw4R34^Lg2`i6ac>e1QB$+sOdGpD76`Am6!-s-W>_PS>5)60`n9?$Hohkobr&dqt`xmk~M'
        '#^!NOPc67?wrkF5+j+;dt=zjfe|&CYV(skg>|b|ubbRs-*TFV_;Qu1rZ^OL3eee?tGYkK)G&!@&F*954nwuYS&(C|IC|LO?Nx-rb'
        'n4Jfvrh$n`DAy-wOu{=p0q^7#Fg*jz&(U!XI$p+2|CW~Fvd>H{+NSjL)6?4rM@GJX7k{|_|5RUJ{ky@5i9eaVKKY{4K9^5;Unl-h'
        'aq<w(lQWQe2O+g}$)1{a$)j(OJQcN)R8}oZrB<(0Y*Bc4O3XCqeJPDHt0Gm@C{k6u;xRTWp85{2=j<if-8&#j!=sWsWmAM*#6Jbz'
        'g*mw9=R1~XXAfSRnE1{eV&eY)6LFuLUi_CO`)sy*esN~SH|=(KdIuDDV~6C{)yq<e*((<s6>p&d-XfzIipB&KnV`_{7Squ9Uj6TV'
        'LlMXOKIi+qTw;NzsurH=HpO$kSC)paNnVZ>k6ShQtljIFvzzDbi_e#olzeP;tp0cA8UOq9<KrKlo10tboL^{%OTA~z&B4=uRdzRY'
        '$WnQ=A`@0}fx(Bb8D7Fn;Ze-PO!%9{-|jX*e;0#~6~nS>(E0ehzVDFfcaouz;;Yju4PBFzS+a#fai@5QqwGTqbM}2*?Ok79owNVD'
        ';2sbV@PPk%Qz(y4+vm1;7MBME=CTK#i3zX!LZ9r`Hz+b=!hXs=OjvtMRP0b>7JjT~ZW(^83)OL(9d0>J9J}g0+g0YFS#1k5By+PO'
        'UFw&miE$Y&r{E{o!ouwQ?CdtbM*8m%3#3~f^uM1PpLxo)uzV4mLg}77lT)($>?N<Htrfl~Fj(<Zv*4Gz;`tlk|E@!$#+59%$_S~F'
        'IO^ObuV?bQgyluyGRt%G)z>ax{)Rs<{8#7s@uAtTI_4e4@R0tXoGQ=GN}j$UucxXG-U7d`-;TGRKi)TX_c$2m+kWroJGKScRjRCm'
        '`(nQ$P1_`RWq6hr?ejL<WB(Q7U^O?|r>9?%mK-yz73Dd*>>0c6mFmty<ryEZ^Y~A~o;eMr)#AJEXb1j%v6ZgRB6!PfZiIXInheL1'
        'h~Y)M{f$)``u_haIo6tQ{iEf@<z)61%+Hh0&&Zzce#m9jQ0P8E93%4LyXDV9{~%iwT70i6e+&B*nO7Zi7yc=-_{Qz$R@krU937#F'
        'a8ewigm4z;QNL^T@$4^4`8qm=bQ68I`(m$xg;`Nh*vBSAS8>t(|JhvMb++rzmgna$2u*FbOVW%@@ibqgdsDRs$Mw7Uw*POd@mC7W'
        'zkU1(bEUW%*OH4-ye|+7d8!SReEPms_=~up7->2chn~1>prQ_*JOkX#9g1WpKB9l~<C91JGxGs_*k8YT^<med;~LjYl6{(LoGI24'
        'bPp8AWmds8_rfbEwcdpH3P<^|_iN2t>~S}{_<zsXqP!kcnUyF#a1zVn?^eP2H{}Q(rM0jgKZDWKQu<6SB(_0KE94oQhix!DJht^e'
        '!v=oN8S3x<E6L%QfWxW!{p18`>U!b3-jeEj!=CY>&-TS+L1K=$oB!VyGw%<7h0Y-t(EGA_*vJOvqY-qiHKYsftc^UB3n~MGvCOvP'
        'd&)P#WolAn@-?_UxPE!)r~iNE<otZ~dnT?;e8;^=d3Jf3{J~DTnXuP2kl)b#m0E<RzFSVc8&(oyUsi{~_#D)ph@=>(7o72K{BzTJ'
        '{PrrmJ(sBbqH+_*rj&0KHW-R8M15e4c+c3f@2uniVW(P*rWC?Vae#^j$_r-I29_o-mKMFFi>7SDwl5$65B#ocH2?XBhlju5SzH>1'
        ')4{PQ3(oOl&wQ$R_geK%_%ko?{mR78hC{)WADNS_@5%o+jbiJKoUvjP{v7?D&MP=^l^sNURWu4)55*Nx+|{WzScyfSoe1}efKwPr'
        'ErLS+A(1xnQtoiow8`8bbl9i0zv~$A>wE6KFWK!)T*u0!jVTUS_+DUNd^<PXszL7Lqa6Pzsl{My7TUuSh;PZ)3XFHP+07W61in3y'
        'X>jEm==-fcO=A(*J9BlI%dQ}ws1`O>I36@UjwhRXXy^`y!@;$Qj{})IJ>|?xtVe4wnO=fo$`@=eHyy|Q3z=-=ZtoKL*fuo0;df~R'
        '|9S1><H4d8Y@3qgg*mvJE(i@L6F0Kf!KxnFZTK@z?8B_BZ{i9yra||~zBrewC45wE_<r!`nhxc4XbDclmH0eiM{z#Jneiu_^oK&>'
        '7XHteTZA77j$s>>)({WnVu~<^z}z7I?xI{Pkq&aRO|?xZKM;iB#6r?WHA2TS$9f8kihOm{>t0%%?P_WHyw6YX|6O2z_3G%~dmRp7'
        'W=4|d=OA_V3%?b88&Ol4SG0q26Lu>9g7Vx<Mlm`g5=D*`e(V1m;k1xdiRR!K!MPq^u2j$Ad*yiW`REG%+&5tSi;1U`3n_N!+@xD%'
        '#=pQK{1;^nxJ0qhc_v-(yx=*quT-qY0>>^&>#&fcg^g`MexMM)c=Qc$RksM;qtG>tBo(3ZV2I!&5d#{vr{^xKmbl)WpPG(btqp&h'
        'ydOaM#W6kI3bza1*;!e-HVUc4dQ&~?uW3bZXH~yaV9Z#Pk6Mm~;d-h@aJAy&XG#36p72RQcTC0#Mp&)s$p<}Di+c2R;=RZToUe;~'
        'aYWp*m|cb1z(`TwO1@me{x80RuEB65oN6hnz*f@L!`*vX*vFp_7IJjr7`7$Hk4$muYCb3U-oxKTb}bJG5yvU?J4vJ7r<|`><c9NJ'
        'k7LO_IXwJzUkp6(Tf$!0a{Bt@OWa5E+9==JXCN7yRV_g{$`w{{Z-=#k7{o)Ku71&TSA^y^3x2kxm7?}!q*~9AzUSjajw@8TpRt?G'
        ')(YDQ?(z50*w1qHka{k|({d3?uFhv$KmMx5@sht=kDV611LkIzmcFNw@@1Z?`8&c=Nn7O#UuXMxCMF@(v;(<Dq5n}%xi~NmlPPKp'
        '2%S?)98^K^#OI(GxD=U*b73jsy_+?IM#aFLYmi}^g?(lw`L~$|*p~VET_18zPxq15RJ`+Zvghn2ac$mGRa3aFZRD5avz&uDZd)(H'
        'Gd#A^%lG?t!>K4-ODYt#jH~V(*-DLl=3^)MwB=Yh<q%bidy8)1&pAc(#Kx{eV*K;;H)6}@|10?;FbWR(JLgs61-OijLg%n{U&zvt'
        '{iDUTNZC5#PqOFGFytJ)xCZv`p@e)i2E~dP^!Rwnt5IW!xyqTRgYifNU1zP(%ZxwgZ@NcC(lshB`;4=zYw*jzjX49q4d?ClpF@`6'
        'otcs4iE((!s?{D9`#$-#tG+{xMW5fvguSPu2Xd}K&7;Ht?Bm9x!NNvT74fH~jWnD=Ts!B5@suLek$nU<`RbgN=>Pk*IDMCgbgqZ<'
        'ef}!^S8}jf#84f@*BtQ>Yaoe^aavkLFUP}nqQ9G{-df1k3H>8c9J;t}si;=#FA<Ao=#PZabylzHL#f{(`)UT$u``%TD-&_b*RSG0'
        'cF3-hFfs{;$FcXfQ5XB|w>&jvR6K4_&XuK(ZZ&^#Ey#A)HBv3o;_IOkCz5R>j%!_$@LAzkq^rkM3(*`JD}2mJdCgtbNH~&yWBe(W'
        '`-t~1oJkcmm(b;69?P<lPXq@~PQp{yA^6|lyS{<HNqn|8@C;@$D}+t?`x$@M2XcYRLEVuVxD=Hk>O6_!#9iM`*IG;GH2UJSf&4!n'
        'W68yI4XXaUfxk)Q^3K!gbPVZ)%0?_^X>pk}GixH!zFx)H2FJARau@KS-$V!bu^$*1{<b{7Ai-`|q-m<NwDp4b{rJ00<X=_wuxFNu'
        '9+hNnfxCZ5+^^8cK5fw*m5%;|Y@vIcI`X@U8evBl<3idlfA?YZ$7KrpFefn|&1I^ZUGxl?e?~{e`MFl(T)$d_3g0CBt4~CzI+8UE'
        ';pH(l!DVO=?>Ps}WmTa5WQ@2bQH!yr^7Wxb&ZqCc5|>9hEJ2)4&Nr>p68>6lfiTbAbws^ZiZc_%%Tk_?i*oc{WoQ)R&cz@7CV9Xg'
        'I}20xJ!0B$&Mrv<Lu$?yTHh*s+e?~eD!mxh$4^5cpJQ&34D9;`;j_Z0$k$pzD6eIfihd*OCcakI(2}TsEI6@tBc{oQqIO~}nN)zY'
        'Vex7mCitE5X?MR`XWt2bksljSbvOv4sYPlHz`BR^du6TQ7NPs;y6Xa?Rl65iR@Lb@bdZa3z4dsc&{Y1Ogx?0@d+3@{w(Y@0D#eJl'
        '8EsT|^hIY0edo^AOK9s>W~Zhie-jS!$Bxrxs~2-v^Ru$E{w(QUy*f`M`dF%O*PS?niL?^c9}0Z+qc0z*xzvJ;9s5Zys9I9!a=I7('
        'nLpDTn}OK<?}$1_{GI%+KPC&EQE7s2InVJqrE=o767$Xa-#3KDscc62TYJ^dk(Lp$$JZ$8X!D9Mw1p(%dWuH1(JgbFLI)Msq2Xk#'
        '@N*PeZ|W<l-_ryw)nc^=BLL#r>&Y4zseWdDa}}Co=B0(cfeTL||DNV({GYjc_3EFxr)^GUc9!Q<l=j#(WjHxc)QI9b$yXhe3+q`^'
        'l-925artXY72nHo**Lv%o2cC-5$_gZ6Op?JpSH9t6h%=CllJ61%b0gXBw>JfRn!87Y7P)M7T&oY7W_|`=j}Uy+ThcoMv@9{^gH|<'
        '#<m@Z%|@5M7Assmw`^2%5BXGQM4He-Yzr^f8~*RfSMz*-Odir-dPl7l$j?gmpCZoGb37|t>o^<EIeM`Ch1Ga|P~9^-Ir#+l_2oIL'
        'x2}#Maoam^h&e>7&<T8<y)l{SqS})0OK8B=b4Z11KGPmO1<k>u!aw}?%XI?JaZD#_aL!Z(eNrNph?_ZP__+3vcnl@xsXSe9bG^G#'
        'a}}<h(`9{FjjGUKXoF7D?`qV#dSwpB=<5^Jkaj6SlhBx?Az35)@L$ofgzsoV0Xo7{#P>7j+^8efb2{i;u}{5$#c1MG;#~95NDRdn'
        '2z$Bm^j=ucV&dZ9zuZd>@N?FZZ9EiSD!QBwX{4q}idg%`67;QtH#~)^rmrKtF`nwncOpNn?sani(2CMihtP8RjJPjZXlBwq8ujxR'
        'Pg6~F`63L7iEw09s(O_C(oA`DB&BdAAHNs=9E;28m1r%>gEfijxU@>O$Fb^j>U)Y=s$VT9C`MST73#%WEkFK>uV=SJ8n&J|h;@{|'
        'C+f#v<a&y=w6%NDw<}U`5NoRDVD5c1a{iEDYQs!r-COt4kML_B$Mm!nPN!H8IMaN=FqvDH1oJt@NEY~$zOft+hqJ&Sa+&Zo-<lnP'
        '8R^bzNg7n12|z=b+GBUqy^7qcQFC2&Y%&~f8_MJ234fi??5J!&{=Ork@6I+;3g5l&EElOfH<?g~3$-TnSTyJ*y~TC5?6;M#PUaX;'
        '=-AZl`$V0f++j`{q9<WR&G9qpyja1_b%5ZYiWcY(grfT803gqT8H(MiL*e3{-FXHHRn3?yFeZLb{QX?j-roNE()9EY&!uw=OkWz<'
        'yHsE<WB+ITMc<bAt~!u)PqoiSZ{V+LxdyZm?yZ#>sEbSzb+5Zf)oJ{h+0;_h6j98=32jE2@HxRhl)p}I+K%xwjo{Zi;eW%gO)AC|'
        'Oa0`7mpU3@zj_fhL1E%|9<dJb2L5W#zX|E@9726a43rA0M<@oQLW6I<$l|M|YYG2IEap^-n7IxAvL>7jPeajD+p!c@0B<S9`MyBX'
        '5X24nl!GbPEo-b50#kLJ`v<~*e0=<Ko*DasSZnNXU~G8s$L{><HqQO-B9oW<PxILoq_@xbw6y8=xmv1U>LbH3cDWsOQOV*OS@(I0'
        'RPO1g+;OqBju&U4rmO_Bq(5cBOSL$%W<Bv*k<je7&1)5@wV7B;<g5Q#*IbBB!_~oy@H(eaMSSPZH?G7Q`wRPsM|`FREwO1Rh@_Y-'
        't`~8_T;$5H!g3C2fP9~>3yi@8>m)z7uAXP3a}1O2$^O-w7~2^yzTbQ#oa*=z<^nIrfg{)0{z3Dv|5$qcygWO*gvCW(KQ-5N?%c!9'
        'V$+z~cQPxC%M|&i_Hc;Eu~Na!oXkDZUaDtnQ=_pka}Bl8$&{xWMb6`XJ9ANcTq>@Q4nUC?&}7uZMs)<Jo@T7#_8!C(*9+WxDKy@M'
        '{Ze)%W->~J4cQM=T}yRPR03vfS1DeX(5x@VFwX^$4r0yEJjNKYM(293H!%mfd6}YL)D@YIn!rdg_b^Hvrp^h}QI3umbD@F*3s%RV'
        'QN+Y7#cRe(Z{za%Fi5F-s*6)`fpd0Ajl%Kb$T40I3JUt@2eH8|_%E>bciN|W`nCC=^^{ud+}kDYS2(v#QjJu__%qM?dTokND|)EL'
        '$|B9579D{as~(X%ccX*s!FBLhS~2D`s1D7@g2zSLR#`-Mdn0<N{_P{JdNC{&aYv40obeaEP~%PW=gWC|fz`S2WH>oqv}Awc!kPlY'
        'TbhS+dK5jKtuO>ez(x7fo?RxmtUo4$FpWl2Xgrch%O$7ABk5=$hLiF!pQjZ)1ktx({vrG?k_P2@1NIs3YX9QvA$xG|B;?oY(EoZ6'
        'CXZ*qmQgO|(de^^H`k2COr6^p9`|Mcn%EDHzkQy$e{pI;pYlk+ho#c`xfT2=huLBZpx<*!;4k^{=UxqSZDl>0$sZ@K4?uFvLLZ+*'
        'I8<UVDGy!5I|i~_VmQ?>)p}T}N{~)iB<|RUfz(1Q(f#M1j=~j@f2(i8U+wi<1SSIsxzJI}H-;sM`K^qED9le^!|1?8w6|ChdE_wk'
        '^gRthF*Ks7o{kgiD&~lnE}Tij*w6q5I?jsT6e{ZkkIDYIIEt0-)9Lh?L=iLIn>f(utAp#Y_lf7Be`XJ^y%k5bnHeQimpStEib6Tr'
        'ooA9JD(W5*c-|BK3v*(wac&`qf9ENyTVOmq1&lvw_tSL$J5H*)KHunDQ)?C)hP910lDKE~8sR?!OJ=rM|HgKKp%o*^`RG2^2=~$y'
        '7Hwm=HZp+b1d4UiZO*(Z7_)QGm6W6QD^}H9tLMf!PspVv*vWS*PlThXk$lcJ3~9+Ga{8t7ZMZ_;14FamA=XuVt=u!{jm$t-TLTv6'
        '$6!4jFZ7cnw1I!!Lme)iPEqG`D3=P&xw_uVGl=icSi1x9|GEa<Ys279szPUUCZ@SJT4454zE^BT#_y}^M&4fz_Tzu?;^3dSY}2!h'
        'zte8t#J_Vh{>1wfp9<%zxrkhpZa4^~TwOQdU(?LmW|?YtQ&t8frwxkB4r^f{<!j2XWH+A6Yo~lXHqyf<hkJe!ZqAvBsgyS?a8eFz'
        's?wr0DO2Fj`P!?weVv<{Tg@UyTC;K>d*<L>o`!3F9PWj2%*_(E@#*wg@)_<o7x{V~74_&L{M+j(j^Kv1SOZ&1F<lqc14XOwk4%N`'
        'P_WQT!ryP|H|Yibx?Lww{Ie~{`^9!F1m=>)sG&HZ>&h|6Y}4zR`hWi*8pw~oR@?svo*CPaSb*(XdX#?kfKyX9$M-7mr|)q@6{2L#'
        'Zn#U-`9-Br^&jR2zMmGoR$vd}_!f&1*HcK(Xlq4JvpyjWi{yKrg-JMO$0^7b(4eEdnpFlj)kj@*b*M?t7U%S6)VNx`u3Yx@ml!8o'
        'YB5?3^j#iGS990lS)7EEULnt;L0^f9<P!3c`jws^#{%Pjj`3HPFg(;lT$w8D;$e+csIJfAe5wsNDf&ux#=jm-q*1L;zlp5JHllUI'
        'DUlaEtU-x;P~L>8Y{N5Rt!BUnt^po!*e1^k{;>=E?^`ahUKahxeAb`D3yEbYd430Gaw`NUbNqUIb?w!-9CS1gcN6~J<r#EcXv4)='
        's)=+Bq|5ZMW@bTl&k$bY<gXKCqd8pey@>Pi6f?v>eT{W!C@;fOrWRh&FTEXqN%Sfja4seVBSYO#D9^YTCItR$SB`~=vCC+TNmctn'
        '8uLos-c6e4Vl(AchYc<|&X|>j#f(bP+jaYnxe$>8)6r1TZ@U$L(Gw#7=9(kxiM1&E`6fjDa1ETKgLu7)JI_e?w@^+tt^2?=nD5y6'
        'iSYul-gkIdtb1S3SWT#E;=YzF`jqK9=%3q3IW0$MO1?KSpHj}Tn@+V*6BM^yU^{VrkZOTs$i%^usTwp@mI?o4KV{6^WCJH*VI`lR'
        'BY(bN(&1uz6Gq|+)IN<yU0>n#&+oIQ=iV~mQk|Izw`)f5m}hYco+Z@=%tQPg)y2iIXOzJ!G`^lVum)Yk?LFt3d3S~2pvkd8^l-ne'
        'Li8|2TwRPvMN@FBu*K>goLF;_ul78~Ny}yZ>~(0K-Hza2twq9yUG&*z?&V4xHxro^`|hCzeo*bdjql`*IAguNj|==utAjXq68@6t'
        'r{@^Zw&sx9hb0ZfYcl-&dM+Xvy<Kfo3(a7-?;`2UIW!kiZK7+%80nghM&erH{H2)@fs<pF_(GaRM{^y{hb7}&c`2@qlJ7>S`orzR'
        'T=wlB627l(M0YgRyyuz#&pe%HHU6qiy^d+h?R~I>MH4PHYVBd_5IxY2R`TCVXHlWaLQGT`-g#{;7V@>exT?e1&?M5hNx~NLE%=LG'
        '9v!zxIyz?mA&gxcgk#B$^B0<7CY|LivPj$)a%n7k?*V_2E9Pvr@52jB4~_hXut$00f3W|13k)*re4gXFvNaqf>-LHHFtHxYhkt8m'
        'B1W!s;?l)teD~Xbj>jJT37&rJXDHblNHtq1`nxZPJyz_W?5oREqd8|svAk%5{!9`YDEB%&c9@gXR88ocZ(bQfhnZnYPKC>17g!74'
        'VeEbW&#|>cdWe1ee2p2Cl#_Z$e`fCpz-#~VQ~cF;9>!lh^c8&O6CcAzKlFQe@b~V6@mRRfq8xK|ry_Al%t6$t>*j7-H&69^Ruvla'
        'sYZqaGuMYOc)kJMG|ok)NidzGxT}b{*B+47I`m=p%))|ueC8?sxu@jp7hFZ=C86>24GPz(wgbs1|MgqAmZJ6wT<jObwXLL^2YT8l'
        '$J+4BlfS?pK6oEK`Uk&<?|%8K_`7fZIsW$#{{cr1?19Co#hmS$xPFDSkWBvCbG8{tJNJ`q7I3c4N?Nr**wnw)L*!kmVLKyJ&`o&-'
        '?nRM9{P?>UDW2?ObiQeU{q^Bq1fM#JAOH2=;<4}jEq?Uy|AX&+<?HzPAN~Qp{Q1w}pZ?eP@#dCI$Vg8?MR>HjZkudSP4%1T0kWnk'
        'G~Zz#lRCdsmza(j@|~R65L_;b0w#N5$jg^_J&d=kHt8OFpdtnqCv6pzS4VcN?A^^Xnpneoc)bhhn3<p)v^{qK#=SuTcW1uZ^FJ4n'
        'Bx0K!Q}9rkCKHDa?ZGoY`8WLN+uy+_KK>DWglzKZkAD<@|F?gGL;LsOTx&h$3n6)t9DN!WTk5d1Fa`6Ocy;}~;2$e#nOe+eR=|>z'
        'OPZ5-XU>N`4UtPodou1<FLz?sj;;9iHy^@hKKU_x@}nQY55D?!{QSG$!@rRo4({KLI;#Qp$q};kviRN>vmT>~gt@LBH78GFDNm=)'
        'wQ|q!mc4yqeoa$@b5y59MV`c9St8tRMevOGqPOq7%=1ntw`lKWEsB3{%beZztbKAk)c^bCin=FA4=A1-oy>jm`Iur{-4KGp=ih-X'
        'TPw6S<KJ<H@>^%S$h`{X0C?5Cgq^h(gl~HbCbJgD5AVaze)`Y&$`?LI@$mq@Os_9I`!s4ut2!2J7-0L!i>Rrrz*v$-_@tO0D<y0q'
        '6JVRVDzufGY~;sYrdm%X%@q-P91nl<Yxvx!K8~;bk3YqCAO3T!dHFf)-LeHkae1gqND_IM>ogC2eqm}DOVcC7<9(=!N}^i8ipG#='
        'b=?d1?(T>``C3&oEXSgdc60~OrNjJC2c6G`g@tjsDK(4yv8wrA=D_^_hK7bdX`dK5;Qx8wvzz|sR9d+cMHWTQH!H3TJq9TUw7+~5'
        '+TB5-R^fU0-l$A;wl?s_a>}uzSRfu=B95OL?MGE{?y83}c!;Mi;P{aP_|CV!fiHaakMY$nejcyC@)G5bKC<5oW~Z;g5}Ts-XDI)4'
        'oTl7<zD3jwoV)$ld#IMS6PG>z>nDiQKZ<Yt*;nzG4}TM1|MC~{k0QqQB7l58VdGB3?>T_Bwi=9)Ze5-m<07A~Wl`9qp{$hbU4ZkH'
        'hgf5}#eDYddte3s5HAkI<>EpyUEj<VxX6|+`*p4bz0IV%Celm#?-hH0%v@|}_(iKu_a%O>4~&1ZoY$ags%0sc^*{}V_Qc@orqd{U'
        'b{8)2yoaF;Be8jCHyebe;hISGe+OY?BV4;tRho~mQ^&An{cHHu6F<j~fB5(Ki?4r0VE?7he+D0-um20eZ}e)f`0NGJIG0GXT&0+<'
        'H&jwwEZxLAYzIY}M`uSPeeTQn=GVT2KmF_{@!3!Q5kCLvPvTGh_!GoGAI4`s^)Y<@bDzeS|MX8N_kIoE`|fw}lYjmpUU}hJ?Ax^i'
        '25l*(t`8$+_W@jv&lb7&uJ{+JJrG-RF&eeyB40Vl*Bmor@Ve)ex)KfN#i{A${*T{d42a_sPoDgkHKkZQw*_a1A8QVY$A$1DS<For'
        'R>KyOjZ5o-Ft|A!c`xq7wVZOXr_G#~C-luC<)&(L1p@Z&#83bAN5l&c2|Pab;Ro@DzkfeI{*m9OpFfWO`K>?0zy0$g*s%5$M1-A$'
        'wyXg2#0f6qbFXI(jTL36Db_%e7U7;#{azxS$wTB_!9RA)P7dR2OD!}783;ak2piVDjK?4SSN#3=|B7t<Rm!=aRc-RAPvSEl{}?{?'
        'M<2zfKKh6FgZm%AKmOncxZKx`&{N0N^)IAx#k%!7?G5KSY|>$_Tpg;jav%}!x$KntXRg!r&Z9<Ch>5gfm!nR7j=}rw!M)o*siOID'
        'xwHXUZy%C9#Q(f5$C+A%-c7;i-x7ua$^}W!ZKasZ$AzpS3|{HNPk!`IlxIIe8t(!8@y9-bhraX$k#nDU>OXK`&rW2eC7`L!jB7)^'
        'aFYI{Le|I44oFMHEsLt3OU_y1_66eC=@q|Ujlar6Q<O?)1UE6a^V|-wM4z3(^yHA}OV?T|QB1Z;j19x7;|H+k?X7rY<EwN%k5e2x'
        'O|^6nt`1%j^EsmSxGVm?eg@UM)|h0>+eabIPr*qxaFZ=+a&q9LTHj?l_pplpJ+BA7->;wS`KHY<UBJ1Jc&S0mPuGk2qR|716a%Ml'
        'Wm^O~Up<bnwQnN-P#~@jbYa7*FX7Q2{}9Ix?L%R12F|xPV0z*zX`Oi=K7<qbG}mhE!;aZ8p&y;TUe3x`@Qqct`-i+Vc_R)M#|0np'
        '=N-hw%QVEf=orO4BVtmmd;RutsXtQ=P$*w9kBnTsgtnM;m48J4@6OLO5d93&eGL)u7$Utz1qYda3ghFKQ6H7$g|-E@64U?wp!1M-'
        '>q#sX)P$gd>h_{)NlSTPBDGA+l`h1Uqh~`fdbfmPkhsWtI123@O&IR&gkyf1{MgQ&B-O7y3-t4};BT&bx&P*zo4C=tc^~6e{BMeb'
        'rB&xyS{)k`YOT$7q3>O$@8#i`RqJoIk!yj^Gl^-^3-xhnYF|Zjcl_0Up1P)p=a9VI`z9M2i}Ep^SSZ2Rj@bh9n%{I^hTnF}dDcpl'
        'Ht`&UJfEdS>#2CL2GUz-#qgdubQAxKY&iqXns+e8wI}(wdfyWimvn!#YQN3BFnK#hcNp)9^Lre3+vnbwZ6~or$6Bebf`9&4W4ZIQ'
        'B)ASPqa2u8f@aRa6idC`?Wm97^`i|E*NKY-mLtCj{<u%g+W`RqA6m*bUxB8U*EuS@o<R1m3#Qt4DXARY8-p?O#u=2p@(!*Hb_#v2'
        'YQ*>9qyI(l7ja0s*OHMf=JjNM{dKqfoFx`G$roD+iZL~N4VvIE${CcGxd&9)h~<1shRXl<h`%pyUrefa$dzmHD0#fD%A|-j#lB|+'
        'D89AB*N>;-GUb7)&4(~Kb%l7DY9kTT<L`;#o$T?RpSjCtZ$17!Kfh|Yg_fOzwXi^}FXwf7@?G&)*LW)>wI~b>Lsn2Q=5ngU8Y3rh'
        '1m};%9DR$(q4%hN{Bs8rna0Oa+6*bjB=fpWPmUh$Y@NC`ra;~ACFPlLZEFN7-#Uibg)z!Sbl(e;|E=)nISJ0uwN>S!XXo#I-07JW'
        'e*8HH^Ro&je9tOykS3K1O<wL1ENAP-%i`kxa5b0QOYWV^w*;V~m2fvoy#8V)xd@9H<?4KRp}KC2W55wrjI!;=u)vrv+`#2Mx!`^9'
        '&-=meUB?~1@78mRc?0tQR?@^*67ocTm5R(a^*tTr<Ge3Y>^t-A%QzpAimQovaOdmL!F!lB)rvRQ!1H15zO0Ie?zIoGvJWQDtVLNP'
        ';ct?;|34g-1$Um#w=dm%(>_z}$w=6zhaoRc{Z{d3ZTY*#pL^M?VY<$@qKo%q^1S3~{3+KhWK>`=tz6wBApEW#m!orV{&cd~o6{6{'
        'M*Pj4qw}&xx8>LT=w3AF%6xD{#>Xj+rWs=?->A4UbQnIGuC8e)xUn`tDpKcvo1#-NHa0-{*S4Z7@5zU6u@R^ami#&LT`>Gj2A`XI'
        '*MkF{I4f$fTCsoZhW}R!|DTL61Zxp*KJPoP6Z<Bcg5yMdRP#Iny%I-Dtk)+ps@}Y(KD5tXBUzS5l;S!_xnxf|uRSau6DKo;_VTX}'
        'RO=C=@Rx?5SX?~cEau;xz8;yhF#a3iFOe<#x>_j)=so3ip{sre_;Veg(D~=+{58=@V&3c~{C&@kxOzH^-t#^ui+JVz8oUpP{m*<n'
        'TpT0is`HSGxu&>#!ryoNbdF)K;Qm~_#A`%GNbAqXYSicStioSB!-O<%(}_rgoIIvJc6R0(T<o)ipNi9@FDJj3wj95~$5fMEI7>Os'
        'q=nU338$D}x4|?2{<Y^_?Xyx}(|1wbP5*(L@^5rVFfz996YI-8g@&8ge-a-Jo=O*Mu25hVdwO`^riu4&Q@mJ@MF{OA=NrAemTo!M'
        '*l;gBAph|TIp$_)c%7$3cBWQhaNB9Jg;9Op!>V<k{(XjBVM#ds*h^?@s1<d-lWMWWu}g6I_2~P=pL;*tmlz-JMR7r<sG&!$TtabS'
        'HWsO7l@@Jx)K(t^e^DROxfIG(+;i%^+=<Y)ccc7?t+4DoDdqzBnGiSOPnvXu;(v*-5c?$a)#tOA33rHRXT@TIwNs%*)Jcw9z0DYy'
        '|A`N@7Sz`-8r0N&(^F6*$=OE5TU3q7V`;d$D_ZpVZ(W-#)(H^)rhpK1y?z)aFT9Ov(s3^0Q`ePNxNJj$k8bKUybFhjo+jZxIns;k'
        'S9|Dqn^<4leW3-7R-NcMvtEDyI%!g!n_pDpO5pCWi5}eqU0ZQ_3gTYag7dE)#n{$JRBQ}@yV&>qgw^;H?~Vs$V>(JB^oDp&O-UW}'
        '0ike{tuCETM?de$Bij&XD7@e8YDU#xf1tH+{&grtwQr!Zjs0DcbIrKCIUJKGbJVrrtJeki*X2>oQTo;)bgVmqYuh4``yZQ;w(ls;'
        'H(KCuGJXq!J9u6|^j!S*ShxdrK3?E;42naY>*94LaLx)_corw_*blm^wx=8<)@UtEh+M9C7cp|J50#neDBQds=|5YC^P2)Ouq_<@'
        '8zWG>W-n%Qt8Utd=f{8gbP=v`4lJqW^=^XqD|Vj1WJ0mn<J87`Sc_{}14+DJ#-3|@@q^?5ANSlpmu;+rhWDkLy$g}W=y^35j^s+;'
        'b7XFL&J;hlg6i>7x|gnXC(*kl3^`A4K?nJh;g!88IUI~eeFd(OHj<=SVGFotg-#Xrm{t3p93%d@tsC>Y{yy5|jrsQX=p(qrd9I5*'
        'A$nu(Ie4W7EYdkHv^PK#76r{~`_S<GevEECgZkGFq2#%D(7z=dmp2jqFYdw^@9pI0H~C||K<zoqCzRmw!6fy0AI!xSbz(hY&*4O|'
        'UdehSLSW<;Ik<^(urd1m;_v7EzEsl}UD+0=oWtK;qv&1>K*y#qpVq(m89rj~6y>3%JS{Y@(>-hqMaSzWkoM#jT;3jufvu-;X?+kZ'
        'FYiUx+Fi&C3_*2iF}l0jV4E3%$72_3(fu|7@s5}B1=r9#-@^7`z7RHA8Q0a{^ExiyF?_sC_$w4MydIs;DY@;Knz({)(qy$2C5Yd('
        '54xB4;KG{Y7<wZTmx*h-H;3W;>nD->tGCd*neh)t<qPj%D8c_sA;V42pL1kt(Y-%T>;>^Z<HNKs5N%sdiS_F>$Iif!t>?8vUjF=I'
        'mf?Nx$MD-|Ca?Nwlr%HH$x8_(O5#s9DA$i<sLzkNiF?dqPcPTo{0yC<m*2+lmNPIuw-=@4PlI%S7dM5Xm+UaSBNo?oM5A-#30Ns6'
        'ieK4@>^Jr!`{+rOBqqR2`J(fD3x)=}F-6*GahZ6-GY#3xdj%E*SF2<3#(TD#G7p(z%1In&pBu&KXfHZjYEV;@18Y_q>Jt*t9iNQ3'
        'BD%h<d(ihr1O~Q8;S%|I_r`E^Zy?Nxb26XWhI2fZLBH2MyBB>?nZ9QV8E&lq=e2%$dKA8SNZn`1{!g{3<zO&sU)c}jR#QEkg3*K`'
        'jsejtb7mVBy3>rGem^!?!9UZG#I-dF%u@gUXk`6t3!J>?lKUU|w>-m2tjDM(f5}DZ^KawYmPq73xefJej$nZ9Wq8vWbi8&FRj(a@'
        '>4n|s-Eb14yJ9f(b|m_?hT_78Ksq*n;$t^LpL`t!`vZ`>emyeZ+J@YKeJBb!fs&|DXp>@LOizY|Ftui<(fcGAQ{thEJB_m7KxhsI'
        'platkFs<8)rj0u=92pB|Iq{`|{KG)kX*42#+aBUZ!hCZCdN!R#H;qoR!65le(XVzw_u^h$+ZqMkGrPq)(A8_;6#uhC>3-wh*r~2*'
        '%rmL@9}b0u?#&rhjFA)#+Joaoein5w)o8XH>kr>g9qhNyVvfFzb2zdMO2_7tS8HE9bOjlD-uI>`1;$l-q0KALAh~oVh2nN6`Zok4'
        ';qeW)`Uc(KYk|mkaVPSUGH|~45-zr$Magl}7tg<g&R372e_JT}--<vljj^54sDAA*hBI^F2|0t|wOhz`Z((5LHuSE41DDoqM%UWS'
        '=vlvoUbhmbZ6p8PPMrM~#Tntf<!wy7y&ucbbngc8ky_Fq^y<{<;L#f}SyYIGU%rO(FCW4napV=^(?0U|{tZF6LcDYS^+4qPYC9%&'
        '#KHXB9-Ix06Z4Q_4erYGZVX~=eBdh^F`rdIx<g&}#JaEc#eEptmxN_H#&|eP@Uka|asbs&OS#oM-zx|Bu{XvUKe3o?m=WvYleBd2'
        'L9y3%B^h|l1Jzt!|8pyDtjSi_ZMU6@rfb-XnwR#V;#WJ+{_+9r|Jl>XI~j-znK>{fq~L68BNh}lF7@=FEF=zwjYrV2_89so1_n0='
        '!}827q`dqF;by`3iC_$E+lA4c`!TjB0ONZPVdR|yXx;QCruQEaKabMyM~KshdEeNXXe^hP!Bbrgw~=^)FlYRiwK|}t79C0HC@&~N'
        'ou&e1YXeZZ`7ktlPoZMlaa6q?fNHwlh#$Xz#%K4T>hW#l!|EDbKmOtwX#A{%Vl(zU`8+0h?O(pSZ`rUv2o0|Upr7Jh&M=~$>VTQ_'
        'GWxq!=Dop=JahSb`M+QHk7|tHbmSVmRMX1tup*p$`sj;e`%+EnUUwCL6y10Rq52GrdQ=|@qifiMs%PF7>*5RE-iPTDEl@@AUuA||'
        'p~t286qr*o(An0C%Y(hBt2HAlG7>q5Pa=BVcGLx)M*KRGy(dlrb@i~vCSYXWVdAPi7}~KL*LUuN=DC+~mEMo++KbU6ComHi4_A2w'
        'q-rZX7BgXPfZIU4OZdBJprr{dQ87r1i$PCs7Y0X%&^I!K?%_d9yB9FMJd5l0DGZNXLFd_4^tQCam{)>x;R(JyR_gP+6`uxj<?FET'
        '(WfyIm#5aigo~c+*z(FD^sWuXY)AnH6Y_C^pO;lq?^Wm+XO3=)dui|1i}vI1syO>Cu5qP2y<$6<iju$E@>gR=vl=)bkk0q6JR8-='
        'KSBc#Pg*DjJ6_(0tfw}>bSwn0Hef!#5M6|iS8s(x_`^&XRp>BE@o+sW594{HrO77;bMw%bl?~|WoP=RtY9?Wp0Jn*3XEI@tj-NUc'
        'hq;JYnBUxuOFY+9QVN%mzQ48>lEq4x6W16CbCVIWg+5o`fMw!*>zUJNPE15+W(K-b(or89hlbo7)TgAOHX{Sog#~CZ=y0})>i5nL'
        '^pjs`4O(<@500NfR;cbl@cQ<f&t#O~#6LfU%aK%P@$;HU^B8uYMEfg8(7!$mgF9kK^Hf29C|vA$_2lxti5kpg8UOCx)+GAzhxx*v'
        'Q(fWZ*qYp(GV{`XU-|I0z-%M$tCsTh@~yS6?8CoqPY|LXeF3de6t^aRKAes)&P7LDB4JvMD@RUYB0C#ivVp?5GS>8-U*(btsy9oa'
        'R8&H#tP=UMFD(-l#{+RGJrgd*v$hUsJB$A8e8Q6Iz{V!R-z2z3w$gdX4ydmeyg#GWqBSvz;_47ul9PdkCiU|aQ>Y_9GP0fN8p&o$'
        'W#zCH6ksGX6PHMb^&};ucwYbp<8oB~FYv87;a(8cTm#V=i22d;=nP2}eNbM9qTNY#=Bp<tmz+k|Yr*g&Yl(y6FqKlqd!$7jFqx@4'
        '{BAkGkN<+U_F+#p<?RBxkKn>qp@-s2Ls8zWNclR+drR#r@ULh@?pym%8+w}Vs}_!ua)Ik`W;V{o$3u=yB97gN$uhbgJwJz#VnJs_'
        'Ut$Vs$Tw^9b79EMfG#=`6M0nI3w$hCCjK}}m{?CoppN}GItE?o>1d>wLS3D}-(xakhR%B>HyiDAtc8xN3JJyev@|#<7oe$C93ygq'
        'k)Ivq8~ii9!deY`c`1go$)C;D;`%Sd#Ea)zif32&@E1Ma@>;YXJ>$*!@oP%U$#``g4&~XBE&Fik^&s?Zq*~|IQ?MP&5YMgTbqZu3'
        'FWYTCOV|2ty*PjVy%4YcACAnbB^1?TET-Hfo_C(E`z7ZQ(qghV-?Zv^zrKB&6ko=`a5yWfAeC3aU7`B$)vO#eoj8WE9ebfaco?WA'
        't{_aEm0DP$qR>`n#_aSc6wka^bGt~jswOrXcH$)vhs!kBpJl5BHo|x?FHhiK5=i->sZsTR!f+(NfcPsDR|^U;Zy?(?HqzglAX84@'
        '*pcY-67kwi!)&3?8%1vJq!{TSKT*hMyjmk_iQi^c_JRAJzrp#p%&KTM?1%NIZ=&%;jCk(GQl0@tYpL#BAA+6@VZQY^;c#Uc#B&*4'
        'c}9gWQat%aM^{?em*0mC?q5hVbfC0NxfZQ4@b5-7EuVJfo9v4E>>lsxec}G+CNu^`Vop;cuHUUyxxObY9Zg%_q}p&hdee#Dt83sQ'
        'eyJdT9vbSVns-_Bb!NtgFmm}K7O1wZEXhY^<Z04OS&#`27sZN)IGr(LTt^7w^59^4-yra3961)4@6pfzh4TUNk%tDq%3@enja%?1'
        'UTTVs!B}1a6yhVV)&R??5b?|q@vN)@-*b|S_&H`;y!gmZ_T~N4n(6b$SRXYh*QxH*ytD&XsE)g|E`;iv5Ol3MiKR%5*keB!lP%Uw'
        'u}+=Hs9J|r>)LL6)^mIN@ALbybmMO5yD^?vT($E57|Aj1<$XlNH<Eb1m9O^Vbtv2u<!9?m6=(#%II9SMYYjS6)6lT-4b<-5OSzDa'
        'Bb&6v#bKcLoLKwDYq8F^)j?lTh^ATt27AwAVq^ek&o-d@Vk_n0EWy)m(ljo!NoX85VYo~f%5{|67)vv09{!u~YYV*9x8i+=!7)KO'
        '$W6H&#8H-r2+UFL;cH*el%g&qa^<;R;`tHW&#!7l^U3H@#^OKz?60=hlHP;<oXpR3s(6m@r&{jPI;v;Zg`xMgAPny!y^yJe`S5A('
        '8^}DLW6!EG+$jgIUZcqGyYjpK$XnDf>dvuPtoiwWG*Mdd%s^Uhs91x}`)c`_d%ougi)Xi0HB-HqEbvEl9pSGNzTQO~T(ssDbP(5Y'
        'esq^<(OIT}+dU2U?1XO(zfJ5H;5A#kZb+f`4b?i#*vC+tolY^JC#;BPD5ow`PQG?J2K^CHaBDPhRaL1rScNU)f7juU1;XD$__OU;'
        'FPXx^AraRplpn5UWa4~evTuL6Z(ne6jpU*{yXnzi9`wQVS?%EvJFm&CJ{+M`Q{BV0em7y?M;f$`?9lnzDY#Q~s5==2TUxoo^90U3'
        '-O|~_lAE57<>#V=fPg=4Nz;fvMZj~<eY`C&DXJ?XcXBkh=(31yof+2SA&Oh0J`<LoN5(zx=~Rt)_MQGnC`w3=j}{dXUPj^nJ?R+;'
        'efpP}C@z6azV9xp#DHE4m(wPClq>VQykD66q1>zFIWLNd-tM!gE7xF#a8?L6C)<JY%DIR$I2RNOS4I|QDSs~(7YUxfBleVA#kl47'
        'D*hC|6k9Wu<)}UrscJDAb>U|)#<f*xjk*Vob6r`rw<hqkQn=^HMS|y}FMZ{a4>yIxj>FKRl)e$5bW-iyvmq2c#6Nv&X{-;W7zoDX'
        ';dET1Jl+<>dAM3;4w}uou`Y3Co;Nf9+2xXondRcL>BZvm=E202F5|&t2qDc<e()%+CZ)?$S^4sn#8jA%hM+$&2bSYus16E8%b8eQ'
        'j7>%l>FG}5`<9qkG)Bh?J{}<akG}LW`F=edIvv$XTAbGu!0oiH^p<&kx3{YWHKuYHh=+PEG+|=64;|+kP+e98JK@iGIaw2t=4?!i'
        '!=$zXXl{n5rdn|P3a(bmO|N&xUyT#SA2l@?%+Et(Y^=z`4lU_+s=LMhmqOq3q_k99o{T_mYMP9OHY9G{kxGz#tS=_hy^vP{%?ocS'
        'gPWN9gUSDc(NFkyt_?!d%ZEshQk{}zCd|V5In}a4HPm9ZQNOwt9>}ixw!2jCL>a|$S%s?oj27`qT1A;IF7}RceMDT+o1BJ<V<*rW'
        '9Y;Q0O7|div_cxrOB&xxHuX|oRO+eT9HD$RMKw~<@e{<`wL)vlgugW<87{{RJoEl}uqliW_rNwffCbyAShp-W?a0YYLTwUh63&yN'
        'wlWF)xSnEN%DyX$QGFBV--P?EquPHg=M1x`7uxB1&Zi`a8i6nt`(M1`nJA=vh_g*cg3%U3wXmrga+Se5t0~9pKYu)Jk?fPUefNCb'
        'i~BIR`LuFreXy_r=it5#5lH*RW}JKJ1QtUz=#9-m+o^a3#dV4^*X(YME_}%MKMj0fA-}Q#S`!?_<&vwsQt?z)$?nQ3uZwc1hcvpE'
        '{lr`&bg`G~AmVj_x7i{I>>KKZ7GymlbRY4&lXQiSIHKxQFmewcMqN}S8X}{xOm%@NAr8*v=^OZS&z|>+xn}8gmeTUHScj&|O2>S0'
        'Ieq61t-eg!(h?a7g?yFu3lCv~yZJp0{=0Z@sTOhM*FYloQj9i|9=J;W#dVqaRJhp3&d=(YNH0a@!9c2+Nds6ZcTrArQ%y<t?QJ?8'
        '595*W@qhfm555!k*oOS6?a}Do5G;3-2JIsJhc-o_;@7)T@ys3!Z;z$?ZGrA!7#x{;s>Rx=7OUJXbbX=jE$+`aOUh(-g%*-l2buLA'
        '54}Ou^gLXYo0fG3#c43gbPt3%;apcMv|v+A?09+bsY|6nr+R9mqWaC@;jWP)%8f=V7D$J(pR$ITByC!@|0w0u4Bx)>@tfwYmPvcg'
        'j1OXZ^s?ADalxpi+O!ff<wW*>){#@CrD!0$*l*b$vOflH!~b?px>Xkm|EGG`O!2fpxxFnWMmz($KUss^cMemWpTu01N#rrsz}(N{'
        '80bq&^``CGD@VPti*vz!-~QgWzf|(<uF31$W4vAKL%iMVxdsTw1=2w2Pi#fc>tR@oEXH7b0a{MRh`j*|*@m-E5&tX{l`neADitUD'
        'J#n8*-@)~fME=W~oAtHBU{L72Bx?KS7K~7StqKl3AGB`6!AF1a1MX{oYPFVn`N<~(B;r-7wIq+pD*9mTcULlV5WIUg#tC2MoR#%i'
        '^q%J)n`?EbHCNygX-~JqMm2Gk&`XjJf9C4GoGdiQCkVfF`?S9w{|`2N{!iM!l4^-X%1!4IlF%BPfB~u*HOG&u`G&Qxz{4c;k(aJz'
        'wxS$%tyV^J8$vg27W;f({)d12dB?gyT-h8ZcZnF_{`MK<KKUl)fup$cR+Q*d==lF5kX@m8iY&_YO#T1sCO&YMR)9E1^aQwH>*1Q-'
        '%(&|nkC||1UTJQ^x#ZNP#CP^){Oo)G>k<0O-@m1Nc<`q`_`$a}{Nfki+V<@8Axa(dgIVTtxk$G#XK`L09Jr|NU!1*u(^?3z-eKA1'
        'n}4)per^<1u~AeHnM524{HexjPKd{a^i&mplUhf8Q0&z@LA^)5uCkM-utfN?M&SHDNm{Li>M`a~?w`t>cYK3$7?}5%ldCP#EaA5K'
        '=TE)N037?*=hMfxMRN|8FHsC!Cj2cg9z@AAJ260cVL7%0Lx}~bI~FNJ*9==`RiU$_LUET<-X(66eD_JYO_41o$<OI+iAnRJTeqG0'
        '(0w2J#x0nC`t9dld?x?s@r<^_)Pe4-Z0`i|V>#81qeZM4t5yDD{K=0lr)A(mQ>|DV=f{8b;CXj`juOu)HZ>U0nVceeGmJmS5aVwQ'
        '4<o&jFSLs1H^N`dzpVfB4j-W!fc%a8kMlG4nZ}EY#q~4J-c|UkHZTbvb?Eg9<vY0}E_vYx4}I$!fAcqg^9jwbcg&2v5$)|<7ov1i'
        '4D?bxkov?XTv~e)13MzcoS5NYC}vX2cnz(`N&L$F0B2Q|;?V27<QKBQop`Z6HhwyA!=__|^Ve>{{Tsnsw*)sNB#kYZh-cc*0xhj-'
        '4}dgbH|g@$_(T!gZk<8&<7K+P1=2!QndxG$yOU}wo;MeB=RCJgKYM1?{p&q_XOSInkYe5<@{r{3<C8yX0#9J7yi8!j_<L^c>G-j|'
        '%kOXazKTC{OnN{7+!ht<dE#KoUzFdg)!qi<Psj1~-#VC|9R{5jO)cD~y}-b1c;x5L_iQ44zA;4ZB%dFmnmCtofcd2ZWQ!my#1_Lw'
        'dEH1h;I$Q~GDxH|SvQJ))iRy4HY(=Y;n&s&(CPm47TiB`YV#X`O%xAkX(r5D;H{~V-Da~y{^NC;ObXxA0>x4V#ehQh<RSdo|6RTq'
        'Fh)dTe59XXwn15%7F@&YahQ{qoRg?GmZNChb}Z%;Qr<SL;P25J33Cf_j~v00K`(F-{?B~}v&tp64(XP0>)&Piyo1gy@aMiK+4n+f'
        '3i%G_mpaaS;(Ppf`|Y>#v)LqSXOEFMx~>UlHoh6fAVog@deiu}C=mW~|Hg3Cy>tlKPj1C!$_u@3MT#}+HAm0jN?eZceVeA3>eNiB'
        'G9>iEwqN~fEuG>Mx8VNa?a#dMc3o`pH8i%Wb&tg&k;YUwhq;Y6hLicRz8047NDSxYlMO5ae>dUC?}yWJVAYnuLovYpww}%woU1dU'
        'E<YEVUHj1Z`dg5*G^#$)shr4z`*7S-%06^Z{LSs-fE&K3`lHA9p8FN7A!Og+zqw6D-!Z<SatJaG91!z39Ir*kkKuYriO^4sEuTj='
        '-yBcEwtgGXxz+quD@~GC-u}eXKYikR|M*btD~CD%5)TC{y;K(`KE4s18&0C@wLmPzRZtGDLdCw5*!9a_KmYQNfBd6|zW7Dv_S<@*'
        'FZ|@EPiVu!FD|qGr+iN~msk(^ap!xGRt*>VjF<2kFDfP*L<pXCv2NzU^D4wCRiR-hjfq0~=B=oGbpx7T--_-{?_idnd8g(7-w|P7'
        '#ePqGEU-6-zKp%J3^@k_gbrd}lgQS5|6;JO`i4iZa-M&<R}GJ0)#rq^CjZ}mfc)Qzxk@eBVn1X$Ki4mAAO1W%KHOJgYZd;iSxBFH'
        'sebdeor#^{{zTxTFGr4Tp%_?uO6K(}`J{skFYZR)+Eci)TmAombcUzlZgauU{QJNEBJb#l+HtOjiQ6U0^-Gj*+{PRCC47_h(yDv)'
        '==FkgxLz@agk!w0P+;fMsyUu(i$&60J&8%E4~c+1jsG7WWsta!#`jr8=d9GhOLd5sY{19!fXRYUs;Bb~9TNCEs?;?N>i4PfB?kST'
        'zDpsSdntY-vLExS7<9doQ>T+@DB@b_I(Z&0|L{?YO|@5B9ux?!ZJ3uBf7yq>dlmNX75*}<*k5pLl}<)OGc@}TR&sx$>iIp3!<!?#'
        'og0Fb`j-wPhd7A$sb74ZVjxK?dY8Ar{-IYNee|i^1Bc9`#bqkLTP$AEW?t4GZoN@xVg4?@Z^>Vyt^QeHpcguAuCyG+;4q=z+~iyC'
        '3aX`eEduLmx<`F*D8>qk$UbC4vJdyxB+^feKOZOi?B(Il5KaT>S<oCiuHsMU<NDl9pL11G{Zd)!b!)YfmoX519d({j%%N3P!l|oL'
        '>vpaiErQ!52YnCMR*h$3VWVrcMud^pOHlhjKKuo?x8x5${;KcOaUxbsYQE4JB(Jd=d)B=4_Ljf@`If71MBw7OlXCak5Tri72^ZD|'
        ';^HgEFnT0KtlRnS!+-Yhnx8!SSoHR{P8v@|blOTPL?4878R1?fi=LTI*!BjGu<x;6<-z!@`k8TLyqx7^U%IZolnh)<NKpGp#4EGq'
        'mAIUl1;c^EFdaTd=Ok@IF~+sGr&6odA(d={Dlt6t-c_OUR%cui%7~vyk0?u}WnTIW;cbw?+)bGA+!`O-o0Q@)2Zi=$?b)Au`1RM1'
        'tbhL5fVI#6I^fWn*N&E-2()yirg?>Zcn*@Tf4;07)s(M_PXyswL80h(xQvDy+~yyCd(f-Xz?zuXwNTz>p3E;KEkoC9<XYb%U&+Xk'
        'KKa$pKT`DMo84D8hbyE*y#-Ia1@nvh&_i|FrH!ZHOs~Ynm^j#S>9Yp@TpheRqr6<9l^vDrS2~fOc`lLhaaZ~=@{J00xCv9Y|CNS|'
        'G_A9=Qp^E+=+#Lztc|p1>F&L#T(?=VzWBP*xqb)S1toM&`VOl9)X!Fk{xsLT9`Q<}R0~IO1;v9w>4=K+8iRtoVlJKdg6C=%OUlp{'
        'pX{&(ho8-SXHWRi=hyu5TVH&LbJ<<jIsN4~{_?v~Z|;g8%*t7!*i{sY$MbQCSo8D8DVE8%4SF@E4Y%YGp@Y@m!>Z1?ji#ia;jJC8'
        'tXq%9EpK2XES&Gh%emZe;#BibzWz6FUfB?gzV$(J^>YW1^ULk%qo2=FO+0=)4Kn3yPjR{IC@PT_i;BGt`q@R8@o<-_Sh9Z#j8+Z)'
        '*+uwr{p{g$@cUwQNc1=G{9_gIC;7xgK`~O-ZlK)11v3H1;E73shj>Svx5RfI|9QnZD<FyW5d5CBKG~Y{$!Jy%Do+KWBR*xhaQ~r}'
        'xHsPneCw%SKl-Uped<ehdzP0qAmG7(M;>`FAmEV)`Tgp7r~G|~P0Ue_@(P)?al)=$n4wtka!%9TZUe8FD^s=CRjL6?j~_)P<&M70'
        'Y+TOE#f79KSPvgU$DtE^4>HWP2zY&cV#2?@);_j5935+pdy^kqhtAhd;NqI2=w5#ki<x=KQceMu^EGf3mcXf@QOvJp^jc1%jC*t9'
        'm9gO=e#bv+)Zyk)MDGhr>9qv*+&nY~MIdkIKBRBjirkl8#kp6vC`inJ@zlxDpl#bP+f~~s&f<!d^ZJM1rfy9s9GYU~Ty%_*x^wsR'
        '&S##{{P6qVf8#^<-S_8rTe}*-c>C7RzuR*j`8i+32ag)L=deupa||>`M&mNCLE?Eyo!;m3K06Ta*orl%JAE3a@YAS26NMqJ!>MLq'
        'y(gR1c}y?y;3CEGGWinss;6^{9BY33SYFf12RxV8pHi|O-+<cZ_u<lO$8cfI5&VCLQPEQ'
    ),
        (
        'c-rl~2XvHIwk2$L_q;GOYu0)*Z{}aK{&}INqx~G(cDJ*Q1GedIH*U8R28^-6#sO@CF$M!7M-e215)#UlODg4@b1LPWb19W7=c+yD'
        '-mgkXAdGPL{PW&F)LNHPsXl#S-*fia=iI<ucinm2dEI&4dEI&4dEI&4dEI&4dEI&4dEI&4dEI&4dEI&4dEI&4dEI&4dEI&4dHv;I'
        'z+HFCWU?OuSh~snf(<us!adw|_y0Y(;|J7!^sn%~e#GwW|EHMW?X|agJG=j`yZ$cD|HNvOR{N^c=3H&F*;d>1=GC^L>DBt0p4IxC'
        'rq%k?n$>z$<&sUipy`#u@65_;jel0vtTxkm%#}T>%^jN6Hm!NJ)9hT$t_OZS{i_idPOtt?cir`$7v5`OVd0M!-s``0+!y{%JJR`p'
        'NvGR8J37(f(i;Jz0~pr>9TPy^08rKi<hKDitw2@_kl7-<U*9s9_%35X<G-VGWK+v)2a4&u)%`%zD9}3tOwqM14!8|QOpOe6>a>%4'
        'CntM;dfom1@ZV}bEX2J+cJ6OyHN)>(47viR!R&^azU`ZWrMSgqQq{N&@=BLMQsJ_QDqLn+rOQm8EwT!iNx@pB_kD3Qdz<k6(#No7'
        'WKB*#%gS9Qahb~?E_E3t^sXp(8B%LpmeMvC`lkT8EvMdWv+CzcrYDC#t4>V(FaH+%0e*fz@bPG?%<n%Mr!+fU7IQb89$>-*b8$P2'
        'N!3omz-^RO!lbBzSxHSHH2zsp$(zahzEm^a;(K4ScpLw$q@UTf=-o)oEUSQ7QVxTp+-*#%aau|{$rnuk-Kx!C))=)@Cue(V{=xTb'
        'jF;%`?tcq5uN~`K=QNwT-~`+~<IrW-xpZW67HRn+9G1jQUctY&ECb&^yYYLWCa;7+TISIz%3S)K2A8LA8tmn?TJ$rcqv0*ZS@ZqC'
        'G}FIE{lIO$qVT6?-ApQ+Zn%4=VMwoa8f0Z|hAGF}*A(B4y<Sqv@DTdxX149?$M5iw+vy8aBKcn;y^~)UB_$q1PQBALFvI)7ZZOXp'
        'CdR%F`}mQ6$Ddd5g?}wEmfwqUW^|?9XqmyB4Z7S0mqA)e98(TUQZ;|J8~9*}W@XsR%Ah_QPc~U`(_<O#26;L3tdDMj{de`vcl(6k'
        'n-)4Z-HXRq+U9gmns`6h=8V;oJsnT_wDi9M?D;)tXGXtuS!^C#!!Y#nQYXWXKZ~jcv*KdRNlUNcaTEJD(cjoo>d@eyfYIn|*i^MQ'
        '^${zbw<SP|*@PnAXN&rVxWr2DbCMG7Bg@6za($oC&qlHv3&jY1O0~z-HR6ODaF|UV!^F^@|C4>N5PP$E<{YdfB@0?SMrn!Lhp*LZ'
        'qw3Rf)F<WqdAO~TPq5f$QZB~co>YV3=qxl{kid~r550nTfS;#&kzLypYcP?JkA@3kI8=4~Zx^1&Nx$pAl7^h4p>U?EuYJ$ruA*Ww'
        'H?i;J0@en)FQLz_^P5E9ebYTxb-A2#78mmc%hW{h|A{_Wh`mlX8wa}wy0luSiQ<><-q|xdlIzgqFT!|iF1Ka&%#4o=1<kM*v=Psi'
        'FY*NoJ!kD%>MKP#*>4qeO5&foJ{U9A{8)<*UpjB|Wd%l}vUs0ek3YL^NniqM!W3{(U$AT1>H5PF85oRA=RX@1LjN1n>Y!H%8cat%'
        '+IU{f`I7g^_1ws`8J%CB-|U3R;kKJhZQgwT|1(Vl(qCSk^Mje;p*Wb_m{V0bOtMn1judQ)KQH0adQr-4+3dwgmr@M}<v!NhUYI1p'
        '-*C*B&4#C<?UDjcI^G~DgR!C$PCAzI;CYNKgn^NKsmebV)<lXc@`apV!F@xMkcT{(0t3=K{+Z#=&fjrShB0Of)Mt#Nn14BXr(mq>'
        '<?){NYtuyuCgSp8ORT;Df2LWPjj-IrRo(;J*h~e-<bR(Yy8C82XJTw<56BA*$z=``=aTA0Jj!$gvt?#y7O%!*9As@AgvVfqK3mQE'
        '#Kg59@jlsH{do~|azXR3c<s{YVQnAr`bibX(VgCas<W}ErsgJYF)pxu#w}Jw4LZdcXsWKna6&GeNwvK1SYI_0ud&$fvlDi2w$WKQ'
        '$F<NasgLN`fyfMWgd}kvn(uRVpI-dEyybBys@?XYcAd7d?^Qt${bg!eZ^`gO*#aHU{L7DNEg`SszaJQAdETwFxQsbX4uibRV_uju'
        'asI7EZ&(Vt!;-m8@#kQEn^h0joE4U#Db6i6x$sQvxks;Nq4|=G`-+il(OT0B_nZa#%zBQiN$IoiYQ*h5LpEL@=&A+w=}4@_P)shm'
        'OUp6X*hF@m$B*}MJBt^*Z@pU6!1{e~3Y3$>kX^^^W{zpE015XIpU)anYrS@|z#n849u{XDCGA$dy7RXTm+tQFzxLMg{v!VH_+5AX'
        '?e(?Gu)36gZ<(6ya8&idEG~6h5|`F^b<Fk?z4y#)m$aOzz7I~D3&zrRZp$1OhG}vw8tIuQ;|n-n=&5g<V{@>OuW;V?a+HhuwLKyQ'
        '>4DMQJ`Kui`jl%Y>c@u2L>MQB(OFc2X;C5BeHFL;>9_*41j>XsM91pL7uh}8JICNOTVcv?6#Oi?hU2fJIL!Xe!2G3U7^dPj%9XGA'
        '4v*!sayR2CdvUwL)H?dB>+1lw!!zC(a`&5Ik~LehYZA5>G&JultRLN$S(dTkifr>^?`^t=9cUdNJ&vAf=*2}&tD>5ozhV*pGJhYu'
        'l8$cjVLM^u(;G(0d!2(bu#mkme63zP<hd5bJ;ps&7E1{OBiWlpJ%G97s(Ie!xe=YCBwC7AQ3mYFYJR=>*hn}`i3(7koDO)5XiCk('
        'th9vlAdAr>S2NKWoCH^LJ!U1v=m<_E|D*F)bdXP)$Tw^G`K_dXJ1#3R9-Tumqn6*Bg?!Q0tKr<m;*Xj9j_EpcK`V5H%`OL>Q(x3F'
        ';?miOlU=*4<KwGtM;G~dk2{cE5F2d-QY}D=!G!`dP-+Jf^&Xt8XmfuQpH!KWU250JOFa%{rN@#~#r5Gr{F&b}KWBR1hq3QFb9pDs'
        '>Gg|#$GC^-lFm>Se_oR>Po|i{e24ix>n~>8y>XeS%+14CybxDS^IB4f-`!VJG1}e+w^N7u#8iqm<a5dje%`*&6!e6r5dL)n{y|C}'
        'WA&_G2}cv-GP!W<Xk;comT3rzwa{nO!PcXJAw`JW-PDhBbZ%o+7hE$Y%w*JhSU!RgqfoOjn=#Vf{rGZf6@GpK_8*JIKiON^;@*~6'
        ';tHy2cec2k?hA!#&rW%PE2eeWm8*B4)CoikOdznZ0diR}2FV}UGcX@ubu;$!B=Iui62>XKzO^7GGu_YqLAh9~w*<)MG3CEkUdxk>'
        '-WtQKs0c0T1!ym?h9)MDu2r+RhC}C8i_>5;%)+6cK&?#0H6-^*x<(h-JJVwf{~0=0JLxPN*RHJIK>i~q{OLMOV=~*XJ{Qk9j@_@3'
        ')g;pDIiIp~HIt?rru@*HQVYj~4%Yrj#-nbNs>W#_(b}0Vu}n_2#>Srg54WnF`g!XZ-xgMV^@gI%^Rv$bok#OpP+@lB4bs9-?vKKA'
        'hobOWfW)(1QQ!)!?eR#*bO;@q!NI%+WXOwQXZXtn9`6oOVJIq-e7<%OKisS_eCy98@aJ5zjzIXhlj_hKnS_a+UbJNvLPz=Ze4atg'
        'Mz%K+m5L6EyKb8v=Gif*C8=bq)%?5+$JR@7Oi*lQdSE*KS}ZUx&`+#CCSvo@MZTE$jX#gs^Esk7Ph&hcN&1wXkL%d7PPh#=iXY9~'
        'zN}@$XF8jc`N7;^|L$AWihSJjSz2k)i|3Q^#J5*nqMmVFY3#-GN22h`X&F|Y5aYR{33%#2G@hpZSamE0y9xUPgGL-JXd<3vnvwc|'
        '_^6Tev%$xcx4@o1OKd*s{o`Rvu3eNzEv)m*Ns7>zlm(}07Ioqz&IvyMVR78bt{asI!`LWbHN&o(K`kA};uFK4@d(3fip6)b3--=F'
        '+poJO!*iVJC$gceQ&-Rvm9b=gXC<!U9IFue$JspzTk|l#7xvlKrSZV#blYcjbM3{&|DD;t-%|0|>lglo34gyvoUMQS+jzWqG~Sau'
        'Hj8bdJi<R7ubdKL<?%Rbv3TitJT(cP@r%RrCnea^G6nyF4oowRLeDspP>2S`J*uU#yuQ}Mj_V_x+7_fB-FZ!K`)d0vuW+a;(LuI9'
        '-qit{eiC)@N_dnt{BIqEpCd)hF|Jo-!ZbUD$=+T}jt-(ulnk3US7UbG7$_w@RK)T3*)KcC!u)~9aO#_$%Sot>QK6o$>qx3yGQVay'
        '!obxG{=J3n!;;e^_zJ5T<~GBnHE|y>kByzZnGeWhf=)eERQl2z(V2Mo>qz&TmsE&u8^o)pMR?_e1h1SF;iZ#eym%~u8tWesUOXbg'
        '3i5}~YX%XS(a4{H*)PjqdE82_TNeK8Iaq(OoX2Np%-$Ie>@(9U28uIk(lT(_pc@@Rb*zHNf<e+VJ(OQ`1*?#EEClH?DcYNe|C;Kc'
        '8S6*AIF;)glNbMnKncf|#a9jC-$wX5uEXC#*JU=;5g<pmG6xls6zF6XH`IezoSTTxM+@U1vKw9(V%pW~udL7Q9U~r>#qP1r&KkzM'
        ')&JF7v$=aI?*BrSedXogG{QgJxjrNnUnz_6!qFJAeF;_(_b~id9>0eF^M~W`0`<*~ie6-^2uH7vH(nHT+gcPGzYBl*o03ykF(od7'
        'o3LheF2-G~ra2OwMJ)$8r@~Q^mV(a4dX(m8A?aiQVV;B@;^;xLKc?}kuF9aBB<?Y5sm;Pneo`+=rI=dD@n`nX93&^)^Em&17yh%N'
        'Vl<r-VL*`!b#WPnSq{f+<GMO2i(6`XUY_GDtm!JN1b)nKf@9Xe>vU|~V8Qs=4gB-5s-oe^6H+|+ZIt`vV<N(w**vuqB98mQ#`x!1'
        'zZkq0l!m>P187y0!l@K;$@=pN%OCUb-f!B0KxoL8nut#uC<kC#s3k~7`do=N(&2e=Vi>2!V40qPc6<O`vP|kLHRo=ICF5Lmau(ba'
        '8*JJ!IOfJ-)s3T3o<TTN&FccjapQy~^SMd7UTffu_}l0?W=Na1T~0(td>VS%o6sJg3Mbi<f!E%y#T<5?<^ZXXV_#n<_vS0s!6`TF'
        '@K`4_quJT9|H0=2tcK=`2O))-|GYs~WP4z5B%UH%pF0vqb{=;F?%e)~|5qLp;~9#<>r$(6v8aP$Z#lOQraPPHey-=#n>Cx4YsI@y'
        '@_c5Re85+yF{`S8G&Q<oQZY5yO)*tR8e<wp%`kf9*_>Cnj}!L}QH<=Zt)*jTVV|R1RyP5MX$tDZbdJ+P{ljY8tiB=OFT3GhSxz@e'
        '{#14<3hi`l!|Vjq$_zdZ$Lm{O{JCzX^R$zFw2{5ApBM41w^n7Y>W15BcfsMocwgU}3+qH-VPXG{#e{vC$*+A`(SrxR33LB?UpSsQ'
        '6hjz`IM=*DZ4v%QiGL2$cPFLTQQZ$Q<s){vP}^l3F62;kx5S^<@aecA;_#GX!Eh1QK8`hd>vgl@Le!_E!)=-2HtjM@LO(HxPASC-'
        'Z(Ma!zqdstV|sXiQr;=TUc>Qs(cd(rq*3l#OgzEr)%6^IR+Dn1s(GEmhyOy{>^y(TN5QcxP#z6{W~dka)oNZpx3GL~ffi+2X@qis'
        '@}m)pYIO@a%1Y1Wn9;L1?9ppR<vtEtv0}wM5B<X*|M-(Hi`337<)e<5gVH^Z9*f2k2O_ZI;8nt#{NRMZLoc#EAlrZbKrG&kE5X5r'
        'QB+G9_meF%`y&5l`Hdr~=9aqONOr_@OAGmVo_`d#AM*lD$)2YzN`;BOPQXO?6Q*v$SEm_3Q+y)fM7*LT-AQ&?FIG{`#g3VTORwR_'
        'QqV(FZVu+C56xt^?EFmcGi~flZ@?7!YV%V1pN;DfpLAbIMU6NaO*IwBOHD=_<<&@Sz#LuE=*u1HT`MU;=H817^6-V@XhMC}+B4#T'
        '!vXW;^jvdk>EAKT#}m?K21OYS1G3bJt6%L({`%9+*clOluZrujqpAlVW;Wpu5m{JyR*V%#qKT7Y=$*KUeB)VaUzQKzOi3GN#N|A{'
        'XSTqeZHny8wxH(lo!XOf$C?l+Dygy9>$4xmKRSwm>a-lP{aHAP)9u9P%&zs5gJ_CXlCC5lNvwb-HU}+vg@m_O;2wtm+yrrv7A?g^'
        'm>>;p@#4?yBl~CwJfzoHd}sH|Y6fO`#iH8D7{z=Rt6NlAocDS=)QCTNhVp_Ou60b_S|A_4Av;Lj?T=~7Vfa|Y!uZU`@d=;GPO=N5'
        'o6Wz`^^Lv6@fT&S8kJ=HVNj9&Mnh!$=e42!+jjqH)sa`8dc5O}_t$$qy%_A-o|KQB1)bQE)ryUYwPf=}c;{*!K22-F?(S)biL-5q'
        'mGk37^`r%iiIvNmGs2$LnpBC(NI9BgQw5Ff&7oO--xirdxo#I=oaS~9yMbe2(-E&HBypZVW&;MJ(=piA#O<Bg{XG7*IdoPr?UKoD'
        'n#JGF@MOsL`NKu_KS%kqn%DcT)$sVWS?!Q=_x9jKw5I03VW4YMK3z*ZSV!8TfsG$f&c*tP#RS%Ws-0&r6q?3;cA+o%>ea^VMmVQ*'
        'oP&%LlSgkprs(&hxHBu0&hLA~b9T?8u4B8N#*xFD5tpn$Ku#WxS2V+~z7Gf5Cvh^r4c*d8&I4w`Ld%|q^tEjnd6)0r7=IK;$<dmS'
        '!7*a?#NzN=JmY<`J*SCocm^{=-Ds*TMrl?mGU#3czdeME{Q;=*k4EJc>hsxgIE<5ozed1cH^F1^2x*s|7@>y7Y;&Aqu4>-}K4!q?'
        'OmO@c*sQPbyRM{={*t4opcHQN3_Qety_How9%(2yu0I<`F+YpfYMrU|NZoY~EoUVHhh858m@cIJ(Kaw4=upj6zHhvYH?JNoOM7$M'
        'MAzn7^XSJgj(_X1&z`3~BVHRi2VM6mj5i-eWA#B~7Vn2Lbw6sQVch>sq(dyKYK+C@@_MdgnfO}?|2g8SQb{t}#lje_(K`m&nUIFb'
        '!5)kabfBs@7o|DrXss=WcBGHGWDa%IH`9dW5anKS|4TgQa+2P0lICalv*w}C(_?*TjZ5aX%H~4oB&A5-djWIAZHzb6WX}sZ+vLq5'
        'J1MViy-ZrEt_~!6d0ZdsYeyHwBcwI*dT%Rfo+keUK4zEx)p=C;Mcx#D6B|Eh=<~qkfn`eDUm=tIt=HavAbabrA2#Hyy=<M>gx1nk'
        'P({7y)=$W(pHeW^6_4T0X!Lho!9e>Z^ws&Hzwtv@=-8p^jnK%Hybl=Wy^-nYy^?xEu72~nPYuPuJXEJ=p+lPG9it+<l$0SqN{qUy'
        '67)8+=hw4pF1_oZ8yUpx@DR!q(@5Ku!a;r5Ra}XI-gc<VDX%qL!{13iTSzn2iIqYQ?5$zv?!P4D+Qj2(%CUGof5ChK#z$<7pdnNN'
        'O>YN0guhEaK|VHy22l#dHermF)k;{LU^$#}>nRlP2@z~>UUyUpahl~~?D|E`#HDsvXSBAFHucYZ>kY#ER{Z@~>jq~><saNZ2Y=#D'
        'i(Nw+BN3ADR}pjJNkpH23Q^~tMzsG^h(7xyBF{dGrm{CM*|{F$va9^wna#FQt~3;reM6pjGwx?LIU1Lama<ZGN;3F3q$8yP6#?<6'
        'qCSD!PO0n^vXYfJxaTXZedBff?)ep1`OK4e`PmgX`|(alzdeJ&);3;m?{8CMqQ9N&ewy<S<022`!3}BYd>qTd>-?1{J08JxsFQSI'
        'BdeeB?-th<m@aBcNGH=L&1+<Omfk71Q>(K1c$sf3j`5g<G=%c=Q^?*P;2rCzn6KG7RQ2d5E~`Hm3rAiP>{D|dr_qe5{_Yjb_8I>2'
        '%P%}I+V+ksHTrRc9=QkkicJ{oiYDBjfhh1<#0NZ!gp2euwfKuqBjVJfNQrp{<8A9PA&aG0TgP)C#+Mq(TWreeWz`*6KXpeZp|4qu'
        'E>Q+t<PS`fHznt=36~IG4Z|C+{vP+;^K<;{pMQ+|e(_5@_Uni7)Z>rhkp~{YhrfRVZ@sVz@2_8njwUrlHXG%><Ma0KnA7kW+)-Xi'
        '{hTY<1+N!KIPWvP%=G9~LZOiFdFQ^czN+z$LsM!V#r+vN1!*txBX+K~qH<oh;N!wxj9KhU*n9}-pP!}QEgsi!sp#246&}%7`<<55'
        'I*+w~+|9-X^dp1s`S8zIzW(5F^BTxP9zpog2aqTK5WOu|5Oa<&4|opo7pM;|5cU_IMjZLV)sw$L%GGBu()>Qg<rKdNe|F!j?xQ14'
        'ur8zKZ1Uzg&2fpC=<P&HTngb|i|&MM)a4i8qYpRW{-6F7|MHWc<M*$u!il5Dkeii(p3YWG4ELiTKMR4o4&tNVzlnQ({tK*l;&Eh>'
        'pTKV9d72P|H9`#TXeQoHgNtm0)t1_WRm3|I%!o?RLAeLdhrM+_mX9+XS$!c6lkKgna!Kcy<8j49`P@K51Nx&gd5kb}Zm*&KDu@4@'
        'pCjdylhBDvcw7^5NMSC;Fvb7$V_#EFM>fzt!ecP$x+6aPtFk_LaJXqb#FrjH#PMGtOY$B%n=TRl&yvlrxDo$Tzkw>^DGW6+{H0{?'
        'H9Wqsx((+$dF8V3XYsI!@}}8|VW?wOTua0p55VtUdKvc-_Afp2EJA~VF+M&H-%GD0d$h1Qm~J%6GEgVaKwNAbe)Hh3u=2TQ(W<WH'
        'oMZR)0Z2Q}X@*JPrU_$oq!k(d9U;jWq1>iFBAw5XV>lVT^@LXP<LJF7k(Z)CRbd9&>q_}pJ|*9n8tO+!Y$oX`K`U65wU~&?!_nV;'
        '2*pPyFfA(KWBm*R!r#Nj*+!z$^l|$>Jl_*8);iS#ZuT5A<3p!?_;*!pd2pz4J#ov!gzY0pj(!s@)h7{4{F89;8ukMIPjdW|t~`ms'
        'hK&OLbni3bB3=iyEy!hVHMf=JC5?(ym`JO)5|&M*H&#6S7#_IyUVN~2Ejro+UUxX`5J{7;ZsTq|@#022_Wb+Uw&yGY51hw9O#?qh'
        'mLSHemtH{7g|l#3wDb78h=ZII57eqm?wbq`rtACJSaT5BKE<mp(ohcXn1Ao3M9BA?Mru?%w4;L<?`uP2RUtBx642FF1DjEcI<ghU'
        'v3fpsQHKuFK?h!bAENh<U?#Sh>midc=IKIu6K14E<vibtPCtX%0Wkit>UF1l_>Z(~CH`4Y*#3&J{WX-~zei*7Uc^$&WxVgh-iLqG'
        'Y2yFLXE4;T2^xix?xCKK+csa8FJF6-Eiw(*n34&XZ5H*)RBZe0n|P2oe%qE$U@$Pv<H6L_BtH0TKmOsq)%YLxy@w}OzJ-V@pW@X&'
        'y@CJd$FCsbstj(o3r@2UMR{2$FU%&&8RK=LYk8O!9i^p|hh_1(T5LWN!@Y<6peHN^9ib{7H=W-6BkAx3wAT=?Opa0NH^MA{ZpB3B'
        'PD6{DVsmOX&%5||M`|5%D4#g~yUm3EVa!Ao3UyCmu9Fj)t(cY<%M1Pdex!*_f5}|XLifXH(m0QQzk2I~W3AMGfe#b5zah?Ff%KR+'
        'IM?_%C+@uP9(zu(|MZyW2>*{L{*vt^tN9pEN0{n{d9dGA_he%PP1$)|TSi~JfP4SxAMwuHe}Zmi4t9qVR+}B$zCMNj@xU59@WM9y'
        '<k9zW^~w&So;^^Cx8TPQufflM^Cof&D*3pKO+U@K+O<G~@;r?4Crw{BTB4KTPHW(EP<lv{%u=jxApObwfz1zX3y|aTr~B}`C!WU2'
        'XP?5#r=P&;RWIVJFFr+mWfAARmc|O?M0w})(Q~jlqtTnc!G+&{f|#}YF%?rN<ds5w)QRjiOiJ?4ah?eY`G05AtBg!an~ifPefYPO'
        'u77Z%^F5C=SinEl{|UsLeGGBu2zQFXasIx>K0kqo6Te2bcqK*%|7lS&*?$9i!c~jLuf7}qD(@I;7CK8SxP9&4wGH?D^v95k#hg!E'
        'WYa0xh4|Uy>+tJUJ8<uFpW%TQx1ge651g7Ulm~x`ho0R?-@lKyHtd7ZY=T`kC-9Aaabxv38^r;&ES375xRP?~*2@Z>6IY#yLHz|0'
        '>dwSt$M4r;^~2BMp?`S*e^~W0ez)>@JaqrR;FmxCCp`J^uMim&$ZaJnI+l;&yOQcL5}k{nH9HWt`b&hb{f1(9kuYY;`KR24j8+WB'
        'rfuTmTzB2|gNfw)JT`ZIZg%pR5C0<h>W60f*OTsi%5&N8KGHXjd1B5`A5e=uOU?gr-XAe%euK!958=wu`_WSLCydo^Aq_#XE2WWi'
        'go4j$wI(h@dlLSvp9V>j3^!9w;?!aL=O5zfCmuylcQ^696Aq^XAMZSgUp&7J|MK!yJpSqqJo54<D9-%~nB9uB#4WhziI4H{s$IDM'
        'nawDxZKCtoVb@OFfWL!lM;%&<OSleY@kvdXyC~MO`9FmxBM`CeFgCyPHui4&3QhG*sH~_#c~vFqD4riZbO?{!{~#Xx+0P-5kHutH'
        'C%VH^z_=xSUl1;@{u~jn?L_#y-#{-ayJr6iHn*<~eOG1o`|3O6iJ7Mu{+jX86TbW_^7yL%I@tJ@Q9trF@}$o|8vJX-U3}0J<$pgS'
        'PT!Bn(+}e6nMWud{~C!`o<dXpY8ZyzM|aUCXr;Ntg%y0RK8wN2!QV*uvl>@-WHRN~?L>xJ(wBSj!t>8SGfDR9c4Jbb!OB1G!ZWY!'
        'LcHi}wAJoJPR1u_t=>X8%r=Bv-iW7GZ^DDGY{k!?`V5f?DsG#$rSRvqh-plX_M<sU#eJ`iw3@Fr5dO)x2>EC)(vODW?Agos@RLJ$'
        '=*hS7%g5ivrtN+hnV3duata>()kAppu}2||j>4#<0QS^+1b*}lV%B_((ARe$di}RBNh)|;ApG4<(x|htg5Hd60e|hA12-&7SqrNh'
        'V?zV`gt7Ox_}F`0_FKC(9qVlq-ETVv+unBdH@t(s+BN8`dK2AMYtY}Y4&&|bVXprJ%nfWrU-=sJ$uH5fRG~FMih9ad*jUJ|v_JDr'
        'Heb_8JkTDMf|;RSN^|EhKGK7AYyN~@vVZpK=;^|5Hy=l+EEt$3yBgjC^Y~WihCjhf-zOOE*oJ|QJy0mW#52GD7-ufU^Zd)9)hwz3'
        'UF(B!xGi&NNXq8<DI4Ep>v53Lgxo{HsJ|q};Z5J*#}B?n?H%0v)CT<N-Oc!?dw+)~U)~J8$ple+93H;!e!TMJv*?XXr9Q|*&=$If'
        '_YUCF>t8^$>7Y<^CLD-=oXBYQOi6QMgj!qcU$OVT81c{DlUiuCnswLDFONC(>OU4KR{pG|?46$^1-<s7{F{%ASx2{eGLL=Y$vW`~'
        'a!zeU){&2qabP=!;uJiFvbmDA=VJJLdEb1sTaWt+c}{z5It-c-UbCTppsp@PUw1oS_u10jh10c-h$H>c-hT<R1G}N^-%9=e1+;^o'
        '!#wl}O#PpdzTbt*f!lES)K#`R?xy&&`T+?4;g)6$#b=}QauUW#v$1gsJMmD&wnO;Iy({r6;=7+dx(VC&Z-!O-HNM)t9)I`a*RgZo'
        'd2Sb5HgCec|NK)(Nf)T)>A13GFBEGJB4G8WNZxju*G~D`5?Q(1limPLLi!)MeTRkd^?Ia({>IQZG}qJKvf;YA^P+h{%I$IgUHah>'
        'oA{kW5Wh=p?NOn<>xZ86D%g{2xMrJ9$RpjKKs=i0T`#f>?a$(`ocu<d0gIN!$4T#a3FVm<9o#NEhDXP6mNej5%^WU`^g}vUj^dF-'
        '%nohG%-|R38VJDfz;S3sPC!<dfasJ$wjfKWKO1h0!SivLT2o>=I)WAGWqGfvj@J*5>^O)ApWK4qyu1?+to#^-Sv%mK`3wnhpOWs{'
        'h=-o}2qVMeq;Yd_&(D5=t$$pD;=~k$zfW51y(0*GeJcv~1@pNwdTFVL)#T@7#rpEI!T(K|-|08MKE^maTB_;oeeuRQpngASmHGV@'
        'n=?HiPkwhSEE5Uu?sv&H9ERk*{g7<<7VT#xe7=(~->jPQja(ET4?}fe0v}&pUfrMiiDE{JlAhl%BaGJ)E_Qn7p9#mgIW2<9D{)aX'
        '4gaxmoF1KnVx$7P!JW_!>_XybK7z(Zadmtc{#}D8YNq&WwZN{QxGDZZ9M+<*p_=YD4r4KS!kjIs3SaFzfoFcVjpF$>JowT!sLOW2'
        'Gqo94W4GeL7q{V;Pi%xpo(8MgfES;89>0Cz1*Aob5b@4#B)@+g;!TIp;4kJF=%r<(`$>1oiozGJhxWbC4)tErbT&V*<oJtsETB79'
        '<&W%6w4akZ)3=^M_Lt|-7nsCr4Sar`civ8Wcp{`{g3*y6)bE#L|7;9<PF#W}RW>~4IbJ6dIC_%fZ=q*&Ic<<tRN?gC5H5^Q;N0j8'
        'vWE)^|J^VQeu=!{bo!kR!IQH%R;NaLZ=Zm_ZemI77y5ve`Y1Ov3QYlG%4L=4>*ylg>xVA&=g807g+r%5M`Ps<7&V{c^BwQw7tei;'
        'Up%`N#{(ib2W{H;A)a{hF$8^e0HU>fk+|t3vUUfeH!RJUN4w3cDo;<G^5KQ^&wcNs9Tk5V>#Y0xo9zq3*A*q?<RYbs*|^JxH`5J9'
        '@BA(n<K4uYg=Zs>r%+)~S-|IgE^B=!9XHD~cvc=f#5uOPYn<&OozC+phXXymLpZLk$0f?g&WwygHB9|B^fhKiwj+Hw7Z(Ws3uOOc'
        'rG=#L^{^YJ;nr!s6Mtb`OpD(7YDAtr3;p;I=B6f~C|6-(;tbql6jw-J%?)gWw&yc6RDOYwh@E(hV(`8bVeoi7II#a)+;i{GvHy>o'
        'Abam1GQYS$wlCrHsmcCG^EYEsQIK)7dFO>uet&a4-}~0o3F85N|9(c2KkQDd<6P#O>#}J6Bb)0+zL0e)2sQaR=#R@3)=ey9t}~k_'
        '%j(QMrR84yC$Hh}#fi-yhusEAc`1&OeO{Q=A$p_(vx5gPJ+u#^(M|+TX>p1)efK~QNgo~A{?t5|eP^TNT#V<~xGwqM<U~Kh)t$I9'
        '-jBrLVw4X`$;Up!*zi6WM!y8~J0XhOf)jz!-2M-Ivk$-c@&ClhKYl{^`=Rn^Ecudxt()|a{&QJVYFtyQjE8P_j{<nt0F;GB{MsZh'
        'g+*HFxgPh0YeaSN#YhbbLt8~L<%2o%^Y(A4eN;6Vjm<${bq&Ygz5st;A27}CAkA*lPC;5!h_iL|IMY8)K0wzTDa5JXL0l{@LR|~1'
        'r<nM>69@T?Lw{@hh2tjq`T#fegI+U?(4q<iO&G|}^e7x8T`=?!T8BcBK3IUxq01=jj6hCx1+PK8^VT|iw)O)ge0T`*4TsPZnn4;w'
        '%IZEYWVK;No^$yY>miq12T<rIaQ|R*+Ipm`iEAocOVyIO?X$V|SF%v3NJd+EF(%pg2H}58{V8Yj^y@Gfoq^%TMy?4R*WtgAE7-WJ'
        '$E-(3M>`TLD-cyyg_yExq}Nqb4mrr@B{+4&JNl_x+x-o(K!_D?<19oaWw<ypg@Dm1l#GgCA&uKQ96+&ujQV8~XKL%vNk6wXHR7<J'
        '9||Oii1^bk6nqtgiP!?P2P)lcuc0|*dFN!I>_2{=^}xQ^JCcwY$m*snhgcFrSp}~ZwuP!t5-UbyRyLpeU{0)Bw3gi$E3RKh!D_ZW'
        'Y>iMy2j!*O@5G<QQ)a8M%(8{%#P6hGbd!8c*kfdM=82{C{xX~08xN`)>TtTf3l}GJ$RA08gZQU%I0hGoXK-Gl#bxRrqtQfpYcE}T'
        '8i^N!5%tDy^j=O!Pk1^8!!w=MR5cR6Ik9)4E#KarJ)D2;)=2Y;k;2FLT}$pILin?}e{3#OL!=A^Q3=9YUuESy{_OJ<>AUN>%eOYK'
        'Gcp;I{oQ2SGxKvsZscjgpYkuKUKq>e$N3t=oy{@)p13b;ZsQ~jlj8_1FG1j>4x+IxRE{JdX0!uAvv!=QZ$?=I@tniP@7FprhO65T'
        'A!*YI%#x1o2w`)ubDe!xGSCs1w2#lNz0G}5e7=%<>C%6hlH}_hOlQg~JvZYKHjktEf)s<IY$Tny2<H;(Rwko!m*g%sU$Zq*MLMRB'
        'o@bilxFkPNUhJS}wa<)RtLHO+px?Rw44YqC6V0H#rv?6{B{(-Y0{;;W&J2xk{Ut6chMhFAo$Q|7?|5e$!Zz$d(=idBhn0CC099w='
        'oX*U4Osk5If1iD6e6gY_EdIC7<Z8C&#BG*W-9*1sQ~b<DTaXe)WhqL|h4Y;3`t>2q{+FEhkXVhTm}D3z?y-4o-_6mJ<O8E{uyJ*7'
        'Uge<A-2VSU_|K0OlWq48b|AH?9MaNCC@M=()85GEJ-FyT?b<QYWOHaKEkn%4Z=s7T!K|nN>I-quC000*)q(N&4AJ+(-^cyp^nJ)|'
        'X0g|K^YtpVd~F(AtIqeT2$J3~?!|uAMCIJDW`xf<R8*ryoI%=#?AWjjJ0@({oc_Ng-Z!?%`LP;MyoZ6U;m~=<-h~*$YO8P>Q7leG'
        ';Wxn)$Ex|d4rdCR>s{$YI@3Od2?CejHvb6q(S-DDKEF#|?)t8IBdp%6la=wg`wc<zCGltWe<S{td_7`QLK;kSV~fVBZp9G}-Nfx3'
        'tDE><Tx93@;1u@>Up~z=0Lv3uo{<$2i=hzGsH&>@br@t<e5_HMSd#F4<1gh3e>Ex1A9hjRWssG7ZnobPn`6P|Ejd!_F&dRkIw)z;'
        'xFetMC@s5*{a1SJKOI(`<}VUIuWztux!t-=GeYd18=vos<y?>D&<=_@Zm&<+x$m)jf#v2?D2tNAD6QmkzOU7^%J^9Oh$yFGVLV+X'
        '?wtGEM54z`iKQO1q+-du%ePi>Fd`jYAxZG0HexU`o7X*@OW@Dq?~QwZRq^@2&1@{t`%Dh~)Ssmx7uhdqnUS7mjC3?WJKo2~U07d$'
        '_XQm@OYxjyiTyj`2aoL(<DK4dd=`IPbUdq#ShbU=OGv#T&k^Q2G(scJufJXVeca!dka~#KE-ccUb3dEI&DIx9#pM(J4d@C^M$Z!X'
        'vwd{fJf<7)XY)=ZWoVR=#x_oS^VUBfe^$SCGYwObP54BhH!%Utia6AyE6`bAjH%&vp6{~x)Rb8B{6WY&G)s<`xtMRx3F|#v#QQep'
        '4|KnVsZpq7lSzM9Uq6@I#dupMDXzP1`~~j6dn7)$h}kr&Az7B1FU8hC%Y;2L*!S)fH7X8AqBk^cQSEsl{@0I3^8S#JW;-7StDenk'
        'o%ZVgKM#Kw_ahBz6(U%RGGHspqW5gf<|JbvS%el<9CG8rAqoycwnT)^nhK!?q+fcxav@i_c<wRI=fP{ohoFv5hLh>@1#1S3O0s{l'
        'N29Fpw($2IR~Q!d_Zn%TfsGp&<rSWrt<z=mo7vo8rXkt9tIX}^FnlFzp8tJocUg>>i7U8qJec86IZJ{66*LzV!fl@8^OPOBKT}VV'
        'AGyu5s7g^_I$s4-K`M;7DKO=y!djRCM*+qA{0xMCu?^q8{SN#-cpn38^?c3D@~%C>*8t3n^rJO4jqfqEaLoqWUl(Z&FenRd4}UNB'
        'cO)de;$ZuGNz2`)CB|@tdD%6nyCC9g6qzrubx(?q4r3xFpZCQ={Mp<phX3{a!{#7s6N=FkB7r8g5cR2SuZ&3{51t$UGwKMWO(^b;'
        '_BNrE?A%(I4O>A5?*rC!*($gT^UxL-4gZfe;|#UI_BvjBSPuSzHl4+IUk5s(uC3Ks@N6!&R#TsRoA&SJ{@ys1KeDL*NcWq(c$*iz'
        'Gka%yO)=fc`hnT?U~mdz-`k71_#$B}*oQw`yG0mlm#}}fhap?r+;~|GSCJZnige`1#bIt@fX^>xJnrLPx9)r7v2>2!rW%w>V=<AI'
        '1Verb^tnmAxk_>|qEh0kH(!S|H~=o|>}{TV216~4=)EfJ-M1M3D$f7fq=N6mKX>OG2&`lKN*UzL{wo&YFT`D8uJ#05gQ*bq1}OhF'
        '1koGza;~3WH|pJYtS>wj-J!`h%!gxZjHY4>&=MwtEw>u>JnGl90%Qe;Vu-D^U~7C?Ea3Y6`|uFqWY=L<(~F7DI@tPJU}&s>uDS?='
        'naRk!5`@IKFxXgJC2e#&@tyubXK^`S=VM8#xi0=zasJo)_~))$<L_I09q_@Hd&Tb`aE=6Jc$gh8tXs~{$rcsyy~M2Exux2KA|!u&'
        '6mgplQXY2gc(xxDvxEF2p{TnkCXJ-N0e`k{Px}=mocXmdW|k5+)3aoiAuBK#6{*R*z5|Ah!JA9nwiX)ab!)Z{fr~VYi!>?Ik=oH7'
        '=%&ceoCaacf4MP-X(5U)R??p}B9$<|O<8#({wa(<@|JD?VIP0Y=R|~V*tt)&@i_9f2RkhaUi(>8LuPT8?T4v}&Et4F={gN3;}G@s'
        'F2sF$gkn$i{GN1tZ$gSg$~|ZK-XPB8#rv7C+<81Y8{Lsg0rwpGF1sAoJo2f+8kB`cBQqitqr@Q&(%*bNwf=j=XYU&9g+9b`0j4MI'
        '%Z)Pz?>XkEFI`5cb8;{gpCjyPbmN#5*}obF#q#m@*?;8vZ%R}jo`7iGephcm3a`&|AMkQH+b^LlP|oM}H(in=_hdNa`}`q45(wqd'
        'AXw$XzOeJ_Udcx;f3TacAzYXj@NpZqwl*pYeNigd^GU<y62IkD@^?#4C0xbz=uD6z_2N0yrYAzz*9NC{M5vQ`dHDNlq}%&jww9QU'
        'k9jNxG?$d3FE*WXt5LDI&SIAP^uHQ9W$tb9|K*LJ{zLrQ12*Y<hY9}!$l7`ltnSI?F0wsH*jm!&KnW_&MMHHg2wBk*)Z`bVzpVpP'
        '6O$;7O@dimHou>vu>V~lBzw=IH!5S%T0CF=JaRPy{jn+B{u%CO!rzonf1gYIl|%kkQiI9#Jmdw?^&*1NQk;bu;&G>LjO!#`GxCiC'
        'EGIWG+-7b;{$baS@;PA^y%rTp$}ywUu3KAIxk#Td{_zn0T1C-q;UBbq#}~;ToPucW0T=6ogtZ6I;V<VrZ%wH|TSy{;wtho7iyXtl'
        'gK)ydrjNqr^1x2-t;FAKk6Md&-I;^<eK0;3S+Zo}n6&wQPZ!rO(#V#`&kE@~;vWlfkD1}m`hhk2osE3MUQmseI1y3<E}|&@DmqKD'
        'G2PQl_>A&8rQ0yIth$_QnKf3%ORUby$J!`{x78M7-=~{UaWM+WXyp5lE!>}7OF0f($7dDxk0bmWm^Qy1{O^ufv#UCB!*Ph$9dJq3'
        'AEI|Zq-;6G>q|P~o8upRiQ?Q`VeJq3VP|6#>T`=wpPq}F<ZP6L%lN%m<k$8^ZH`GpGx<kXd=~GIg?S3Ip#jR_2I5Kgll?Emf4-3)'
        'ux27(a23^HCM_T3;StCR3Piai8Xc5NO|{p<tQmxxaXRBBZw`06HBvUN;M>=O)%MBeT|*seXXxqu&dskq;r#fwPq_NRRKmQ%MSFDA'
        '@cnX<_MYeaUNQVx{xuqty=?r?zWvF4vFr9YBx?^5_xN$_nGeLjdk}5s6i7K940U-G$G)$(2gS-n^dx6tHlr9u(ksU7GBgEC_<UyH'
        'dQ8SY6#+5Gra0OdEL&8U@a>7)9iqSx+rOlsR^T7P+>%dmBfnz7JL4tFD|3X{>?o?maAF2Zg0CPi_!3G*QBY^8FjQNPncf!IW=E(m'
        'rg)CZ#!6hioSN0m<|g>w5v+#bqL|9Y96)`>?VPj_)0Mi(K{OT@<I=Ic*#6G*_;mGS`1;*vvE%jU&=an_QAaD;-dDMZ{9-@fTi+zB'
        'a<aL+v+`oOkk{UN@7vG~yZ0$K9wF{I=n}0v1PSW{@`0oePvPY1El5@*aqN3KJ5U@)I2TsIT}-)GA?cl5(ksLjEtJRV<w9MD=e^{U'
        '9U(FplZwy~C|<O;i*Idz_hlKzWLX0L=UtEg!d5BxMy|j~b~@fceKx8{MQLa_vO+E+KPn8hN%80^NWo}BDfC0_Flh#0A^v9T6+H}N'
        '%3FC2l;wAXyJ=<uGlRY8Yfz(_{5Z)!1mWBKJm=r|6z@KDf5B&OJTBh)+7r^x{_q>|=dV6p-WQqZu_<dj3-=jintUua3+Fd}!Zo)+'
        'LHK93Kr72jSnl}O)%W)H$k!hwyFch=wl7+D5b_O2NLTK~o)5l2TXzriGqb1=%V8nR?F9^vQh_5FM-w(Jp;F9w_Xg%Ua&#_wu98O1'
        'C@1_y!v5htZA$maII{dyIEpV`fvdcc$J<-s?`tOV73MFF!W!Ne6Dhf<PY@$H;5<@-&Lb=I5;8-A5O?G-aw4uk7IqmCVIjDD{yc(@'
        'p2pR0PeT0l2_$SkiSW()5x#B@BHr4AsJHgG63Opl*6*&n9;2D6s{b@4&NVT6H+kz~0?(3;h|a*FH{Ql%LLTE^CtK?>o{%27T>M4r'
        '4?sj*Bj$Eb@AR3?=Q{fOCy0qmKx%3R3MlUCvdUp2{LT60US6mYaG>|r2$`_IuXhc6FLC7%<Mte;RTBvNa-J`nltSL-NUq^NlXWHt'
        'bGa0^y>WMG{FiQAud;rl>$@wOppF!wPnv>p;-_&{7C+~(DjQ`v8JII@F*-4Z?w&rBWfdZF*KvfsvlGgVhap+d`1S}r_kL&6#>1ZA'
        'HCs=yH7R~8-v1kx8~LqR@uQqm7w*wXitJwh^$7c=v-KltbkVbZxoRZ_uBNaxzuf+(r1=Myi+}vueIBuw_gP=a3H#tTcOm$A0Mf`W'
        'L(T>w=WGyAQV%0xZ!M@?gug4FV(k@SKS#E|4%4bF#QB=UT>7pO%^_l8O$=KftPt?GCs(5@T#DX=B(z=?!$!Q$eBgHQ_h}^-zsFPZ'
        'P#=*1cZnJ{;zU;g#Yy@u`P6yhB^5@hsxeqWI;x-)t+i^3W4%bZ8jp~-cW|yvSbGrhYxcQC@9o3+w?A6R$D`hQ>xaHEse&_sPnncu'
        'd_2&{qwN37awj*U+CLf}zxX6Qvy?PYtrO`D7>iH&V!8MytlJMC{u1JU_W9)IuaP2FK`d1w<ZC|^96k??igLap;`}@>1`L1VA1CR@'
        'wg@T4V{?S{_|yjtmqpN}m+-!6yCTDIjCT)Qxo;0V(zHPd#7`yYiBqB@Rslzunz)7fm(Fd?yEXn+#(xZd>bu&I7))mr32}n->NIJC'
        'nviHrXBKn+v}Ki$FP6iURf;LHi)L{mTB^#S42>b~`G$Ppuv<ocaCObj!ELKn{k3;);N3p_`(x7{V{3dU7vlIcUuJocGo=xk2hU;S'
        'bN8ddKaBal+eLbPQjz(}a>su~UcJe*4~qkr-}xGs{R5GanuSoZedRYtQE=ou)PYfCYlOd-e>fNCFdil?6RpJ1Rbl*VR>I~&#KD?V'
        '4M%PbhDGV<4!^b^jc@F}nef*p7jR8eA0CH3HWpbz$K;hS3x5m6V<+Xw-Q+_(A{89;GmFvM>{3*R#Xw8EW~FnpKC<|HmiZUO4QEju'
        'aaA&Evhxsg@I2z*+UrdH;20t{>^R120xSG}v=G1cV96R*b1}%vTt55P%Sw1X^2%r1vEhYZBJ=QRzIT^FQGyYX{DI}}dCoM?JpYg%'
        '`fvUQGPwd$sSKfneWBkuvVWnC$<nwFm<c1FCSm#0kT?y!;YskMFzuU%4$22uUCo+Zh1uj{v|J($lyt2&&HSW^cuAXD1bePv%N3U*'
        'NLyyYQp{q^GVGshfnm*TpZNgq55jdwo`DW=5}aiX^ZMYLmKAb41NoVY`k_aeh77UD6S?kdk96HWYtV<E{nNsljE_G?6Vg9m<GN(?'
        'PTxFy_Wxk$Ddrt`=Phh_={`ul+E2Qo5p$9POJ7*nKQ4FQ|NjNC)VU@'
    ),
    ),
}

# Theme config per character: (bar_rgb, (low_mood, mid_mood, high_mood, done_mood))
_THEMES: dict[str, tuple[tuple[int, int, int], tuple[str, str, str, str]]] = {
    "bocchi": (
        (244, 143, 177),
        (
            "( ;>_< ) panic...",
            "( >_< ) focus...",
            "( *w* ) almost!",
            "( *w* ) done!",
        ),
    ),
    "yoimiya": (
        (255, 167, 38),
        (
            "(o_o) warming up...",
            "( >_< ) firing up!",
            "( ^o^ ) almost!",
            "( ^o^ ) boom! done!",
        ),
    ),
    "kurumi": (
        (165, 214, 107),
        (
            "(-_-) booting...",
            "( >_< ) cooking...",
            "( ^v^ ) almost!",
            "( ^v^ ) ez done!",
        ),
    ),
}


@_functools.lru_cache(maxsize=None)
def _decode_art(name: str, phase: int | None = None) -> bytes:
    """Decode and cache the raw 96x96 RGBA bytes for a character (and optional progress phase)."""
    if phase is not None and name in _PROGRESS_ART:
        encoded = _PROGRESS_ART[name][phase]
    else:
        encoded = _ART[name]
    return _zlib.decompress(_base64.b85decode(encoded))


def _tty_stream():
    """Return the underlying stream if pwntools (pwnlib.term.term.Wrapper) wrapped sys.stdout."""
    out = _sys.stdout
    while type(out).__module__.startswith("pwnlib."):
        inner = getattr(out, "_fd", None)
        if inner is not None and inner is not out:
            out = inner
        elif _sys.__stdout__ is not None and _sys.__stdout__ is not out:
            return _sys.__stdout__
        else:
            break
    return out


def _stdout_is_tty() -> bool:
    """Safely check whether the underlying stdout stream is an interactive TTY."""
    out = _tty_stream()
    isatty = getattr(out, "isatty", None)
    return bool(isatty and isatty())


def _default_color(*, check_tty: bool = False) -> bool:
    """Resolve default color output honoring NO_COLOR (non-empty) and optional TTY check."""
    if _os.environ.get("NO_COLOR"):
        return False
    if check_tty and not _stdout_is_tty():
        return False
    return True


def _visible_len(text: str) -> int:
    """Return printable column length excluding ANSI SGR escape sequences."""
    return len(_ANSI_RE.sub("", text))


def _make_bubble(
    message: str | _Sequence[str] | None,
    height: int,
    *,
    min_inner_width: int = 8,
    align_center: bool = False,
) -> dict[int, str]:
    """Build speech bubble rows positioned proportionally to portrait height."""
    if message is None:
        lines = list(_DEFAULT_MESSAGE)
    elif isinstance(message, str):
        if not message:
            return {}
        lines = message.splitlines() or [""]
    else:
        lines = [str(line) for line in message]
        if not lines or all(line == "" for line in lines):
            return {}

    vis_lens = [_visible_len(line) for line in lines]
    inner_w = max(min_inner_width, *vis_lens)
    bubble_lines = [
        f"  ╭{'─' * (inner_w + 2)}╮",
        *(
            f"  │ {line}{' ' * (inner_w - vlen)} │"
            for line, vlen in zip(lines, vis_lens)
        ),
        f"  ╰─┬{'─' * inner_w}╯",
        "   ╱",
    ]
    if align_center:
        top = max(0, (height - len(bubble_lines)) // 2)
    else:
        top = min(max(0, round(height * 0.1)), max(0, height - len(bubble_lines)))
    return {top + idx: text for idx, text in enumerate(bubble_lines)}


@_functools.lru_cache(maxsize=32)
def _render_portrait_rows(
    char_key: str,
    width: int,
    use_color: bool,
    phase: int | None = None,
) -> tuple[tuple[str, str], ...]:
    """Pre-render portrait rows as (full_padded_row, trimmed_row) pairs for fast reuse."""
    raw = _decode_art(char_key, phase)
    height = max(12, round(width / 2))

    x_spans = [
        (x0 * 4, max(x0 + 1, (x + 1) * _SIZE // width) * 4, max(1, (x + 1) * _SIZE // width - x0))
        for x in range(width)
        for x0 in (x * _SIZE // width,)
    ]

    ramp = _RAMP
    ramp_max = _RAMP_MAX
    rgb_lut = _RGB_LUT
    stride = _STRIDE
    rows: list[tuple[str, str]] = []

    for y in range(height):
        y0 = y * _SIZE // height
        y1 = max(y0 + 1, (y + 1) * _SIZE // height)
        dy = y1 - y0
        row_starts = tuple(sy * stride for sy in range(y0, y1))

        cells: list[str] = []
        active = -1
        last_glyph_len = 0

        for x0_4, x1_4, dx in x_spans:
            wr = wg = wb = wt = 0
            for rs in row_starts:
                for i in range(rs + x0_4, rs + x1_4, 4):
                    a = raw[i + 3]
                    if a:
                        wr += raw[i] * a
                        wg += raw[i + 1] * a
                        wb += raw[i + 2] * a
                        wt += a

            if wt == 0:
                cells.append(" ")
                continue
            coverage = wt / (255 * dx * dy)
            if coverage < 0.27:
                cells.append(" ")
                continue

            r = wr // wt
            g = wg // wt
            b = wb // wt
            lum = (0.2126 * r + 0.7152 * g + 0.0722 * b) / 255.0
            density = (lum ** 0.72) * (0.7 + 0.3 * coverage)
            if density > 1.0:
                density = 1.0
            glyph = ramp[round(density * ramp_max)]

            if use_color:
                rr = rgb_lut[r]
                gg = rgb_lut[g]
                bb = rgb_lut[b]
                packed = (rr << 16) | (gg << 8) | bb
                if packed != active:
                    cells.append(f"\x1b[38;2;{rr};{gg};{bb}m")
                    active = packed
            cells.append(glyph)
            last_glyph_len = len(cells)

        full_row = "".join(cells)
        if active != -1:
            full_row += _RESET
        if last_glyph_len:
            trimmed_row = "".join(cells[:last_glyph_len])
            if active != -1:
                trimmed_row += _RESET
        else:
            trimmed_row = ""
        rows.append((full_row, trimmed_row))

    return tuple(rows)


def _compose_frame(
    portrait_rows: tuple[tuple[str, str], ...],
    bubble: dict[int, str],
) -> list[str]:
    """Attach speech bubble rows to pre-rendered portrait rows."""
    out: list[str] = []
    for y, (full_row, trimmed_row) in enumerate(portrait_rows):
        bubble_text = bubble.get(y)
        if bubble_text is not None:
            out.append(f"{full_row}{bubble_text}".rstrip())
        else:
            out.append(trimmed_row)
    return out


def _validate_character(character: str) -> str:
    if not isinstance(character, str) or (char_key := character.lower()) not in _ART:
        valid = ", ".join(repr(k) for k in _ART)
        raise ValueError(f"character must be one of: {valid}")
    return char_key


def _validate_width(width: int) -> None:
    if not isinstance(width, int) or isinstance(width, bool) or not 24 <= width <= 96:
        raise ValueError("width must be an integer from 24 to 96")


def render(
    character: str = "bocchi",
    *,
    width: int = 60,
    color: bool | None = None,
    message: str | _Sequence[str] | None = None,
) -> str:
    """Return an ASCII portrait with an optional speech bubble.

    Args:
        character: One of 'yoimiya', 'bocchi', or 'kurumi' (case-insensitive).
        width: Output width in terminal columns (24 to 96).
        color: Enable 24-bit ANSI foreground color. Defaults to True unless NO_COLOR is non-empty.
        message: Custom bubble text (str with newlines, sequence of lines, or "" to hide).
    """
    char_key = _validate_character(character)
    _validate_width(width)
    use_color = _default_color(check_tty=False) if color is None else bool(color)
    portrait_rows = _render_portrait_rows(char_key, width, use_color, None)
    bubble = _make_bubble(message, len(portrait_rows))
    return "\n".join(_compose_frame(portrait_rows, bubble))


def banner(
    character: str = "bocchi",
    *,
    width: int = 60,
    color: bool | None = None,
    message: str | _Sequence[str] | None = None,
) -> None:
    """Print the colored ASCII character and its celebration bubble."""
    if color is None:
        color = _default_color(check_tty=True)
    print(render(character, width=width, color=color, message=message))


def solved(
    flag: str | bytes,
    character: str = "bocchi",
    *,
    width: int = 60,
    color: bool | None = None,
    message: str | _Sequence[str] | None = None,
) -> None:
    """Print a banner and a regular, copyable flag line."""
    if isinstance(flag, bytes):
        flag = flag.decode("utf-8", errors="replace")
    banner(character, width=width, color=color, message=message)
    print(f"\nFlag: {flag}")


def _format_duration(seconds: float) -> str:
    secs = max(0, int(seconds))
    mins, secs = divmod(secs, 60)
    hrs, mins = divmod(mins, 60)
    if hrs:
        return f"{hrs:02d}:{mins:02d}:{secs:02d}"
    return f"{mins:02d}:{secs:02d}"


class _Progress(_Generic[_T]):
    """Live speech-bubble progress bar with expression transitions (tqdm-style)."""

    _BAR_WIDTH = 20

    def __init__(
        self,
        iterable: _Iterable[_T] | None = None,
        desc: str = "progress",
        *,
        total: int | None = None,
        character: str = "bocchi",
        width: int = 32,
        color: bool | None = None,
        clear: bool = False,
        min_interval: float = 0.05,
        unit: str = "it",
    ) -> None:
        self._char = _validate_character(character)
        _validate_width(width)
        self._iterable = iterable
        self._desc = desc
        if total is None and isinstance(iterable, _Sized):
            total = len(iterable)
        if total is not None and total < 0:
            raise ValueError("total must be non-negative")
        self._total = total
        self._width = width
        self._stream = _tty_stream()
        isatty = getattr(self._stream, "isatty", None)
        self._is_tty = bool(isatty and isatty())
        self._color = _default_color(check_tty=True) if color is None else bool(color)
        self._clear = bool(clear)
        self._min_interval = max(0.0, float(min_interval))
        self._unit = unit

        self.n = 0
        self._postfix = ""
        self._start = _time.monotonic()
        self._last_draw = 0.0
        self._last_phase = -1
        self._drawn_lines = 0
        self._cursor_hidden = False
        self._closed = False

    def _phase(self) -> int:
        if not self._total:
            return (self.n // 10) % 3
        pct = (self.n * 100.0) / self._total
        if pct <= 30.0:
            return 0
        if pct <= 80.0:
            return 1
        return 2

    def _build_bubble_lines(self, *, done: bool = False) -> list[str]:
        accent, moods = _THEMES[self._char]
        elapsed = max(1e-6, _time.monotonic() - self._start)
        rate = self.n / elapsed
        phase = 2 if done else self._phase()
        mood = moods[3] if done else moods[phase]

        bar_w = self._BAR_WIDTH
        if self._total is not None and self._total > 0:
            frac = min(1.0, self.n / self._total)
            pct = 100 if done else min(100, int(frac * 100))
            filled = round(frac * bar_w)
            filled_str = "█" * filled
            empty_str = "░" * (bar_w - filled)
            if self._color:
                ar, ag, ab = accent
                bar_vis = f"\x1b[38;2;{ar};{ag};{ab}m{filled_str}\x1b[38;2;95;95;105m{empty_str}{_RESET}"
            else:
                bar_vis = f"{filled_str}{empty_str}"
            header = f"{self._desc}  {pct:3d}%"
            bar_line = f"{bar_vis} {self.n}/{self._total}"
        elif self._total == 0:
            pct = 100
            filled_str = "█" * bar_w
            if self._color:
                ar, ag, ab = accent
                bar_vis = f"\x1b[38;2;{ar};{ag};{ab}m{filled_str}{_RESET}"
            else:
                bar_vis = filled_str
            header = f"{self._desc}  {pct:3d}%"
            bar_line = f"{bar_vis} 0/0"
        else:
            pos = self.n % max(1, (bar_w - 3) * 2)
            if pos >= bar_w - 3:
                pos = (bar_w - 3) * 2 - pos
            left = "░" * pos
            pulse = "███"
            right = "░" * (bar_w - 3 - pos)
            if self._color:
                ar, ag, ab = accent
                bar_vis = (
                    f"\x1b[38;2;95;95;105m{left}"
                    f"\x1b[38;2;{ar};{ag};{ab}m{pulse}"
                    f"\x1b[38;2;95;95;105m{right}{_RESET}"
                )
            else:
                bar_vis = f"{left}{pulse}{right}"
            header = f"{self._desc}  {self.n} {self._unit}"
            bar_line = bar_vis

        if self._total is not None and self._total > 0 and 0 < self.n < self._total and not done and rate > 0:
            eta = (self._total - self.n) / rate
            time_str = f"{_format_duration(elapsed)}<{_format_duration(eta)}"
        else:
            time_str = _format_duration(elapsed)
        meta = f"{rate:.1f} {self._unit}/s • {time_str}"
        if self._postfix:
            meta = f"{meta} • {self._postfix}"
        return [header, bar_line, meta, mood]

    def render_frame(self, *, done: bool = False) -> str:
        """Render the current progress frame as a string (portrait + live bubble)."""
        phase = 2 if done else self._phase()
        portrait_rows = _render_portrait_rows(self._char, self._width, self._color, phase)
        bubble_lines = self._build_bubble_lines(done=done)
        bubble = _make_bubble(
            bubble_lines,
            len(portrait_rows),
            min_inner_width=28,
            align_center=True,
        )
        return "\n".join(_compose_frame(portrait_rows, bubble))

    def _draw(self, *, force: bool = False, done: bool = False) -> None:
        if not self._is_tty or self._closed:
            return
        now = _time.monotonic()
        phase = 2 if done else self._phase()
        if not force and phase == self._last_phase and (now - self._last_draw) < self._min_interval:
            return

        portrait_rows = _render_portrait_rows(self._char, self._width, self._color, phase)
        bubble_lines = self._build_bubble_lines(done=done)
        bubble = _make_bubble(
            bubble_lines,
            len(portrait_rows),
            min_inner_width=28,
            align_center=True,
        )
        lines = _compose_frame(portrait_rows, bubble)

        buf: list[str] = []
        if not self._cursor_hidden:
            buf.append(_HIDE_CURSOR)
            self._cursor_hidden = True
        if self._drawn_lines:
            buf.append(f"\x1b[{self._drawn_lines}A\r")
        buf.append("\n".join(f"{line}\x1b[K" for line in lines))
        buf.append("\n")

        _sys.stdout.flush()
        self._stream.write("".join(buf))
        self._stream.flush()
        self._drawn_lines = len(lines)
        self._last_draw = now
        self._last_phase = phase

    def set_description(self, desc: str) -> None:
        """Update the label shown at the top of the progress bubble."""
        self._desc = str(desc)

    def set_postfix(self, text: object = None, **kwargs: object) -> None:
        """Set optional extra status info in the bubble (call with no args to clear).

        Examples:
            bar.set_postfix("0xdeadbeef")
            bar.set_postfix(hits=3)
            bar.set_postfix()  # clear
        """
        parts: list[str] = []
        if text is not None and str(text) != "":
            parts.append(str(text))
        for k, v in kwargs.items():
            parts.append(f"{k}={v}")
        self._postfix = ", ".join(parts)

    def update(self, n: int = 1, *, info: str | None = None) -> None:
        """Advance progress by n steps and refresh the live bubble."""
        if info is not None:
            self._postfix = str(info)
        self.n += n
        is_done = self._total is not None and self.n >= self._total
        self._draw(force=is_done, done=is_done)

    def close(self) -> None:
        """Finalize the live progress bar and restore terminal cursor state."""
        if self._closed:
            return
        try:
            if self._is_tty:
                _sys.stdout.flush()
                if self._clear and self._drawn_lines:
                    self._stream.write(f"\x1b[{self._drawn_lines}A\r\x1b[J")
                else:
                    is_done = self._total is None or self.n >= self._total
                    self._draw(force=True, done=is_done)
                if self._cursor_hidden:
                    self._stream.write(_SHOW_CURSOR)
                    self._cursor_hidden = False
                self._stream.flush()
            elif not self._clear:
                elapsed = _time.monotonic() - self._start
                if self._total is not None and self._total > 0:
                    pct = min(100, int(self.n * 100 / self._total))
                    print(f"{self._desc}: {self.n}/{self._total} ({pct}%) in {elapsed:.2f}s")
                else:
                    print(f"{self._desc}: {self.n} {self._unit} in {elapsed:.2f}s")
        finally:
            self._closed = True

    def __iter__(self) -> _Iterator[_T]:
        if self._iterable is None:
            raise TypeError("progress() requires an iterable when used in a for-loop")
        self._start = _time.monotonic()
        self._draw(force=True)
        try:
            for item in self._iterable:
                yield item
                self.update(1)
        finally:
            self.close()

    def __enter__(self) -> _Progress[_T]:
        self._start = _time.monotonic()
        self._draw(force=True)
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()


def progress(
    iterable: _Iterable[_T] | None = None,
    desc: str = "progress",
    *,
    total: int | None = None,
    character: str = "bocchi",
    width: int = 32,
    color: bool | None = None,
    clear: bool = False,
    min_interval: float = 0.05,
    unit: str = "it",
) -> _Progress[_T]:
    """Wrap an iterable or create a manual live-bubble progress bar.

    Examples:
        for i in progress(range(100), desc="decoding"):
            ...

        with progress(total=100, desc="bruteforce", clear=True) as bar:
            bar.update(1, info="0xdeadbeef")
    """
    return _Progress(
        iterable,
        desc=desc,
        total=total,
        character=character,
        width=width,
        color=color,
        clear=clear,
        min_interval=min_interval,
        unit=unit,
    )


def long_to_bytes(n: int, blocksize: int = 0) -> bytes:
    """Convert a non-negative integer to big-endian bytes.

    Compatible with Crypto.Util.number.long_to_bytes when blocksize is specified.
    """
    if n < 0:
        raise ValueError("long_to_bytes() cannot convert negative integer")
    if blocksize < 0:
        raise ValueError("blocksize must be non-negative")
    length = max(1, (n.bit_length() + 7) // 8)
    if blocksize > 0:
        rem = length % blocksize
        if rem:
            length += blocksize - rem
    return n.to_bytes(length, "big")

def bytes_to_long(data: bytes | bytearray | memoryview) -> int:
    """Convert big-endian bytes to a non-negative integer."""
    return int.from_bytes(data, "big")

@_functools.lru_cache(maxsize=256)
def _xor_byte_table(k: int) -> bytes:
    """Cached 256-byte translation table for fast single-byte XOR."""
    return bytes(i ^ k for i in range(256))


def _to_xor_bytes(x: bytes | bytearray | memoryview | str | int) -> bytes:
    if isinstance(x, bytes):
        return x
    if isinstance(x, (bytearray, memoryview)):
        return bytes(x)
    if isinstance(x, str):
        return x.encode("utf-8")
    if isinstance(x, int) and not isinstance(x, bool):
        if x < 0:
            raise ValueError("xor() cannot convert negative integer")
        if x < 256:
            return bytes((x,))
        return long_to_bytes(x)
    raise TypeError(f"unsupported type for xor(): {type(x).__name__}")


def xor(*args: bytes | bytearray | memoryview | str | int, cut: str = "max") -> bytes:
    """Fast pure-Python XOR supporting multiple inputs and repeating shorter keys.

    Each argument may be bytes, bytearray, memoryview, str (UTF-8), or non-negative int.
    Set cut='min' to truncate to the shortest input instead of repeating shorter inputs.
    """
    if not args:
        return b""
    if cut not in ("max", "min"):
        raise ValueError("cut must be 'max' or 'min'")

    items = [_to_xor_bytes(a) for a in args]
    if len(items) == 1:
        return items[0]

    lengths = [len(b) for b in items]
    if cut == "min":
        n = min(lengths)
    else:
        if 0 in lengths:
            raise ValueError("xor() cannot repeat an empty input when cut='max'")
        n = max(lengths)
    if n == 0:
        return b""

    # Fast path for single-byte XOR (e.g. brute-forcing 0..255 keys)
    if len(items) == 2:
        a, b = items
        if len(a) == 1 and len(b) == n:
            return b.translate(_xor_byte_table(a[0]))
        if len(b) == 1 and len(a) == n:
            return a.translate(_xor_byte_table(b[0]))

    bo = _sys.byteorder
    acc = 0
    for b in items:
        lb = len(b)
        if lb < n:
            q, r = divmod(n, lb)
            b = b * q + b[:r]
        elif lb > n:
            b = b[:n]
        acc ^= int.from_bytes(b, bo)
    return acc.to_bytes(n, bo)

import math

# Langsung bind ke fungsi C bawaan (tanpa overhead wrapper Python).
# Mendukung 2+ argumen sekaligus di Python 3.9+: gcd(a, b, c, ...)
gcd = math.gcd


def egcd(a: int, b: int) -> tuple[int, int, int]:
    """Extended GCD cepat memakai math.gcd & pow() di level C.

    Mengembalikan (g, u, v) dengan g >= 0 sehingga a * u + b * v == g,
    dengan pasangan koefisien Bézout minimal (setara Extended Euclid standar).
    """
    if a == 0:
        return (abs(b), 0, -1 if b < 0 else (1 if b > 0 else 0))
    if b == 0:
        return (abs(a), -1 if a < 0 else 1, 0)

    g = math.gcd(a, b)
    if g != 1:
        a //= g
        b //= g

    if b == 1 or b == -1:
        return (g, 0, b)

    b_abs = abs(b)
    u = pow(a, -1, b_abs)
    if (u << 1) > b_abs or (b_abs == 2 and a < 0):
        u -= b_abs
    v = (1 - a * u) // b
    return (g, u, v)


def batch_gcd(nums) -> list[int]:
    """Bernstein's Batch GCD (Product Tree + Remainder Tree).

    Untuk setiap n_i di nums, mengembalikan gcd(n_i, prod_{j != i} n_j).
    Efektif untuk mencari faktor prima yang sama di banyak modulus RSA.
    Elemen bernilai 0 diabaikan dari pohon produk dan menghasilkan 0.
    """
    vals = [abs(x) for x in nums]
    n = len(vals)
    if n == 0:
        return []
    if n == 1:
        return [0 if vals[0] == 0 else 1]

    if 0 in vals:
        out = [0] * n
        nz_idx = [i for i, v in enumerate(vals) if v != 0]
        if nz_idx:
            sub = batch_gcd([vals[i] for i in nz_idx])
            for idx, g in zip(nz_idx, sub):
                out[idx] = g
        return out

    # 1. Product Tree
    prods = [vals]
    while len(prods[-1]) > 1:
        lvl = prods[-1]
        nxt = [lvl[i] * lvl[i + 1] for i in range(0, len(lvl) - 1, 2)]
        if len(lvl) & 1:
            nxt.append(lvl[-1])
        prods.append(nxt)

    # 2. Remainder Tree
    rem = prods.pop()
    while prods:
        lvl = prods.pop()
        last = len(lvl) - 1
        is_odd = len(lvl) & 1
        rem = [
            rem[i >> 1] if (is_odd and i == last) else rem[i >> 1] % (x * x)
            for i, x in enumerate(lvl)
        ]

    return [math.gcd(r // x, x) for r, x in zip(rem, vals)]


def jacobi(a: int, n: int) -> int:
    """Hitung simbol Jacobi (a / n) untuk bilangan ganjil n > 0."""
    if n <= 0 or (n & 1) == 0:
        raise ValueError("n harus bilangan bulat ganjil positif")
    a %= n
    res = 1
    while a:
        tz = (a & -a).bit_length() - 1
        if tz:
            a >>= tz
            if (tz & 1) and (n & 7) in (3, 5):
                res = -res
        a, n = n, a
        if (a & 3) == 3 and (n & 3) == 3:
            res = -res
        a %= n
    return res if n == 1 else 0


def legendre(a: int, p: int) -> int:
    """Hitung simbol Legendre (a / p) untuk bilangan prima ganjil p."""
    if p < 3 or (p & 1) == 0:
        raise ValueError("p harus bilangan prima ganjil")
    return jacobi(a, p)


def tonelli_shanks(n: int, p: int) -> int | None:
    """Cari akar kuadrat modular r sehingga r^2 == n (mod p) untuk p prima.

    Mengembalikan akar terkecil (0 <= r <= p // 2), atau None jika tidak ada.
    Akar pasangannya (jika r != 0 dan p > 2) adalah p - r.
    """
    if p < 2:
        raise ValueError("p harus bilangan prima")
    n %= p
    if n == 0:
        return 0
    if p == 2:
        return n
    if (p & 1) == 0:
        raise ValueError("p harus bilangan prima")

    # Jalur cepat 1: p == 3 (mod 4) -> 1 pow()
    if (p & 3) == 3:
        r = pow(n, (p + 1) >> 2, p)
        if (r * r) % p != n:
            return None
        return r if r <= p - r else p - r

    # Jalur cepat 2: p == 5 (mod 8) -> Atkin, 1 pow()
    if (p & 7) == 5:
        n2 = n << 1
        if n2 >= p:
            n2 -= p
        v = pow(n2, (p - 5) >> 3, p)
        i = (n2 * ((v * v) % p)) % p
        r = (n * ((v * (i - 1)) % p)) % p
        if (r * r) % p != n:
            return None
        return r if r <= p - r else p - r

    # Kasus umum: p == 1 (mod 8) -> Tonelli-Shanks
    q = p - 1
    s = (q & -q).bit_length() - 1
    q >>= s

    # Satu pow() untuk mendapatkan r dan t sekaligus
    x = pow(n, (q - 1) >> 1, p)
    r = (n * x) % p
    t = (r * x) % p

    if t == 1:
        return r if r <= p - r else p - r

    # Verifikasi QR cepat dari t (cukup s - 1 kali pengkuadratan)
    chk = t
    for _ in range(s - 1):
        chk = (chk * chk) % p
    if chk != 1:
        return None

    # Cari non-residue z via Jacobi (mulai 3 karena 2 selalu QR saat p == 1 mod 8)
    z = 3
    while jacobi(z, p) != -1:
        z += 1
        if z == p:
            raise ValueError("p bukan bilangan prima")

    m = s
    c = pow(z, q, p)

    while t != 1:
        i = 1
        tmp = (t * t) % p
        while tmp != 1:
            tmp = (tmp * tmp) % p
            i += 1
            if i == m:
                raise ValueError("p bukan bilangan prima")

        b = c
        for _ in range(m - i - 1):
            b = (b * b) % p
        m = i
        c = (b * b) % p
        t = (t * c) % p
        r = (r * b) % p

    return r if r <= p - r else p - r


sqrt_mod = tonelli_shanks

from collections.abc import Iterable
import math


def _crt_pair(r1: int, m1: int, r2: int, m2: int) -> tuple[int, int] | None:
    """Internal merge dua kongruensi (asumsi 0 <= r_i < m_i dan m_i > 0)."""
    # Pastikan m1 >= m2 agar pow() selalu dihitung terhadap modulus lebih kecil
    if m1 < m2:
        r1, m1, r2, m2 = r2, m2, r1, m1

    if m2 == 1:
        return r1, m1

    diff = r2 - r1
    g = math.gcd(m1, m2)
    if g == 1:
        k = (diff * pow(m1, -1, m2)) % m2
        return r1 + m1 * k, m1 * m2

    if diff % g != 0:
        return None

    m2_red = m2 // g
    if m2_red == 1:
        return r1, m1

    k = ((diff // g) * pow(m1 // g, -1, m2_red)) % m2_red
    return r1 + m1 * k, m1 * m2_red


def crt_pair(r1: int, m1: int, r2: int, m2: int) -> tuple[int, int] | None:
    """Gabungkan dua kongruensi x == r1 (mod m1) dan x == r2 (mod m2).

    Mendukung modulus coprime maupun non-coprime.
    Mengembalikan (x, lcm(m1, m2)) dengan 0 <= x < lcm(m1, m2),
    atau None jika tidak konsisten.
    """
    if m1 <= 0 or m2 <= 0:
        raise ValueError("semua modulus harus bilangan bulat positif")
    return _crt_pair(r1 % m1, m1, r2 % m2, m2)


def crt(
    remainders: Iterable[int],
    moduli: Iterable[int],
) -> tuple[int, int] | None:
    """Chinese Remainder Theorem (mendukung moduli coprime maupun non-coprime).

    Menyelesaikan sistem x == r_i (mod m_i) untuk setiap pasangan (r_i, m_i).
    Mengembalikan (x, M) dengan 0 <= x < M dan M = lcm(moduli),
    atau None jika sistem kongruensi tidak memiliki solusi.
    """
    pairs: list[tuple[int, int]] = []
    for r, m in zip(remainders, moduli, strict=True):
        if m <= 0:
            raise ValueError("semua modulus harus bilangan bulat positif")
        pairs.append((r % m, m))

    if not pairs:
        raise ValueError("remainders dan moduli tidak boleh kosong")

    # Pairwise binary-tree merge: jaga ukuran operand tetap seimbang
    while len(pairs) > 1:
        next_pairs: list[tuple[int, int]] = []
        it = iter(pairs)
        for a in it:
            b = next(it, None)
            if b is None:
                next_pairs.append(a)
            else:
                merged = _crt_pair(a[0], a[1], b[0], b[1])
                if merged is None:
                    return None
                next_pairs.append(merged)
        pairs = next_pairs

    return pairs[0]

from dataclasses import dataclass, field
from typing import Sequence

# Standar FIPS-197 AES S-Box & Inverse S-Box
AES_SBOX: tuple[int, ...] = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)

AES_INV_SBOX: tuple[int, ...] = (
    0x52, 0x09, 0x6A, 0xD5, 0x30, 0x36, 0xA5, 0x38, 0xBF, 0x40, 0xA3, 0x9E, 0x81, 0xF3, 0xD7, 0xFB,
    0x7C, 0xE3, 0x39, 0x82, 0x9B, 0x2F, 0xFF, 0x87, 0x34, 0x8E, 0x43, 0x44, 0xC4, 0xDE, 0xE9, 0xCB,
    0x54, 0x7B, 0x94, 0x32, 0xA6, 0xC2, 0x23, 0x3D, 0xEE, 0x4C, 0x95, 0x0B, 0x42, 0xFA, 0xC3, 0x4E,
    0x08, 0x2E, 0xA1, 0x66, 0x28, 0xD9, 0x24, 0xB2, 0x76, 0x5B, 0xA2, 0x49, 0x6D, 0x8B, 0xD1, 0x25,
    0x72, 0xF8, 0xF6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xD4, 0xA4, 0x5C, 0xCC, 0x5D, 0x65, 0xB6, 0x92,
    0x6C, 0x70, 0x48, 0x50, 0xFD, 0xED, 0xB9, 0xDA, 0x5E, 0x15, 0x46, 0x57, 0xA7, 0x8D, 0x9D, 0x84,
    0x90, 0xD8, 0xAB, 0x00, 0x8C, 0xBC, 0xD3, 0x0A, 0xF7, 0xE4, 0x58, 0x05, 0xB8, 0xB3, 0x45, 0x06,
    0xD0, 0x2C, 0x1E, 0x8F, 0xCA, 0x3F, 0x0F, 0x02, 0xC1, 0xAF, 0xBD, 0x03, 0x01, 0x13, 0x8A, 0x6B,
    0x3A, 0x91, 0x11, 0x41, 0x4F, 0x67, 0xDC, 0xEA, 0x97, 0xF2, 0xCF, 0xCE, 0xF0, 0xB4, 0xE6, 0x73,
    0x96, 0xAC, 0x74, 0x22, 0xE7, 0xAD, 0x35, 0x85, 0xE2, 0xF9, 0x37, 0xE8, 0x1C, 0x75, 0xDF, 0x6E,
    0x47, 0xF1, 0x1A, 0x71, 0x1D, 0x29, 0xC5, 0x89, 0x6F, 0xB7, 0x62, 0x0E, 0xAA, 0x18, 0xBE, 0x1B,
    0xFC, 0x56, 0x3E, 0x4B, 0xC6, 0xD2, 0x79, 0x20, 0x9A, 0xDB, 0xC0, 0xFE, 0x78, 0xCD, 0x5A, 0xF4,
    0x1F, 0xDD, 0xA8, 0x33, 0x88, 0x07, 0xC7, 0x31, 0xB1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xEC, 0x5F,
    0x60, 0x51, 0x7F, 0xA9, 0x19, 0xB5, 0x4A, 0x0D, 0x2D, 0xE5, 0x7A, 0x9F, 0x93, 0xC9, 0x9C, 0xEF,
    0xA0, 0xE0, 0x3B, 0x4D, 0xAE, 0x2A, 0xF5, 0xB0, 0xC8, 0xEB, 0xBB, 0x3C, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2B, 0x04, 0x7E, 0xBA, 0x77, 0xD6, 0x26, 0xE1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0C, 0x7D,
)


def _gf256_mul(a: int, b: int, poly: int = 0x11B) -> int:
    res = 0
    while b:
        if b & 1:
            res ^= a
        a <<= 1
        if a & 0x100:
            a ^= poly
        b >>= 1
    return res


def _build_gf256_tables() -> tuple[list[int], list[int]]:
    """Tabel exp/log pada GF(2^8) mod x^8 + x^4 + x^3 + x + 1 dengan generator 0x03."""
    exp_tbl = [0] * 512
    log_tbl = [0] * 256
    val = 1
    for i in range(255):
        exp_tbl[i] = val
        exp_tbl[i + 255] = val
        log_tbl[val] = i
        val = _gf256_mul(val, 0x03)
    return exp_tbl, log_tbl


_GF256_EXP, _GF256_LOG = _build_gf256_tables()


def invert_sbox(sbox: Sequence[int]) -> tuple[int, ...]:
    """Menghitung invers dari S-box bijektif."""
    n = len(sbox)
    if len(set(sbox)) != n or min(sbox) < 0 or max(sbox) >= n:
        raise ValueError("S-box tidak bijektif sehingga tidak memiliki invers unik.")
    inv = [0] * n
    for x, y in enumerate(sbox):
        inv[y] = x
    return tuple(inv)


def gf256_univariate_poly(sbox: Sequence[int]) -> dict[int, int]:
    """
    Interpolasi polinomial univariat eksak P(x) = sum c_d x^d atas GF(2^8) (0x11b).
    Mengembalikan dict {derajat: koefisien} untuk suku tak-nol.
    """
    if len(sbox) != 256:
        raise ValueError("Interpolasi GF(2^8) hanya untuk S-box 8-bit (panjang 256).")

    coeffs: dict[int, int] = {}
    if sbox[0] != 0:
        coeffs[0] = sbox[0]

    # c_255 = sum_{x in GF(2^8)} S(x)
    c255 = 0
    for y in sbox:
        c255 ^= y
    if c255 != 0:
        coeffs[255] = c255

    # c_d = sum_{x in GF(2^8)*} S(x) * x^(255 - d), untuk 1 <= d <= 254
    nz = [
        (i, _GF256_LOG[y])
        for i in range(255)
        if (y := sbox[_GF256_EXP[i]]) != 0
    ]
    for d in range(1, 255):
        inv_d = 255 - d
        acc = 0
        for i, ly in nz:
            acc ^= _GF256_EXP[ly + (i * inv_d) % 255]
        if acc != 0:
            coeffs[d] = acc
    return coeffs


def _is_affine(sbox: Sequence[int], n: int) -> bool:
    """Menguji apakah S(x) = A*x ^ c atas F_2 dalam O(2^n)."""
    size = len(sbox)
    c = sbox[0]
    expected = [c] * size
    for i in range(n):
        step = 1 << i
        basis_i = sbox[step] ^ c
        for x in range(step):
            expected[x | step] = expected[x] ^ basis_i
    return all(a == b for a, b in zip(sbox, expected))


@dataclass
class Vulnerability:
    severity: str       # "CRITICAL", "HIGH", "MEDIUM", "INFO"
    category: str
    detail: str
    attack_hint: str


@dataclass
class SBoxReport:
    in_bits: int
    out_bits: int
    standard_status: str                 # AES_STANDARD / AES_INV_STANDARD / AES_MODIFIED / CUSTOM
    bijective: bool
    is_identity: bool
    is_affine: bool
    is_involution: bool
    ddt_max: int                         # Differential uniformity (delta)
    ddt_max_prob: float
    top_differentials: list[tuple[int, int, int]]  # (count, dx, dy)
    nonlinearity: int                    # NL(S)
    lat_max_walsh: int
    lat_max_bias: float
    top_linear_masks: list[tuple[int, int, int]]   # (|W|, a, b)
    alg_deg_min_component: int
    alg_deg_max: int
    min_deg_mask: int
    sac_max_dev: float
    fixed_points: list[int]
    opposite_fixed_points: list[int]
    cycle_lengths: list[int]
    univariate_deg: int | None = None    # Hanya untuk 8x8 GF(2^8)
    univariate_terms: int | None = None
    aes_diff_indices: list[int] = field(default_factory=list)
    vulnerabilities: list[Vulnerability] = field(default_factory=list)

    @property
    def is_safe(self) -> bool:
        return not any(v.severity in ("CRITICAL", "HIGH") for v in self.vulnerabilities)

    def summary(self) -> str:
        verdict = "AMAN / KUAT" if self.is_safe else "RENTAN"
        lines = [
            f"=== S-Box Analysis ({self.in_bits}x{self.out_bits}-bit) ===",
            f"Status       : {verdict} [{self.standard_status}]",
            f"Bijective    : {self.bijective} | Affine: {self.is_affine} | Involution: {self.is_involution}",
            f"DDT (delta)  : {self.ddt_max} (max prob = {self.ddt_max_prob:.6f})",
            f"LAT / NL     : NL = {self.nonlinearity} | max |W| = {self.lat_max_walsh} (bias = {self.lat_max_bias:.6f})",
            f"Alg. Deg F2  : min_comp = {self.alg_deg_min_component}, max = {self.alg_deg_max}",
            f"SAC max dev  : {self.sac_max_dev:.6f} (ideal 0.0, AES <= 0.0625)",
            f"Fixed Points : {len(self.fixed_points)} | Opp. Fixed Points: {len(self.opposite_fixed_points)}",
        ]
        if self.univariate_deg is not None:
            lines.append(
                f"GF(2^8) Poly : deg = {self.univariate_deg}, non-zero terms = {self.univariate_terms}"
            )
        if self.cycle_lengths:
            lines.append(f"Cycle Lengths: {self.cycle_lengths}")

        if self.vulnerabilities:
            lines.append("\n--- Temuan & Kerentanan ---")
            for v in self.vulnerabilities:
                lines.append(f"[{v.severity}] {v.category}")
                lines.append(f"  Detail : {v.detail}")
                lines.append(f"  Serang : {v.attack_hint}")
        else:
            lines.append("\nTidak ditemukan kerentanan struktural maupun kriptanalitik.")
        return "\n".join(lines)


def check_sbox(
    sbox: Sequence[int],
    inv_sbox: Sequence[int] | None = None,
    out_bits: int | None = None,
    verbose: bool = True,
) -> SBoxReport:
    """
    Menganalisis keamanan S-box (default 8x8 seperti AES, juga mendukung n x m bit)
    dan mendeteksi jenis kerentanan kriptografi yang umum pada soal CTF.
    """
    size = len(sbox)
    if size < 4 or (size & (size - 1)) != 0:
        raise ValueError("Panjang S-box harus pangkat 2 minimal 4 (mis. 16 atau 256).")
    if min(sbox) < 0:
        raise ValueError("Elemen S-box tidak boleh negatif.")

    n = size.bit_length() - 1
    max_val = max(sbox)
    m = out_bits if out_bits is not None else max(n, max_val.bit_length())
    out_size = 1 << m
    if max_val >= out_size:
        raise ValueError(f"Nilai maksimum {max_val} melebihi kapasitas out_bits={m}.")

    vulns: list[Vulnerability] = []

    # 1. Identifikasi terhadap standar AES
    standard_status = "CUSTOM"
    aes_diff_indices: list[int] = []
    if n == 8 and m == 8:
        t_sbox = tuple(sbox)
        if t_sbox == AES_SBOX:
            standard_status = "AES_STANDARD"
        elif t_sbox == AES_INV_SBOX:
            standard_status = "AES_INV_STANDARD"
        else:
            diff_fwd = [i for i in range(256) if t_sbox[i] != AES_SBOX[i]]
            diff_inv = [i for i in range(256) if t_sbox[i] != AES_INV_SBOX[i]]
            best_diff, ref_name = (
                (diff_fwd, "AES_SBOX") if len(diff_fwd) <= len(diff_inv) else (diff_inv, "AES_INV_SBOX")
            )
            if len(best_diff) <= 32:
                standard_status = "AES_MODIFIED"
                aes_diff_indices = best_diff
                vulns.append(
                    Vulnerability(
                        severity="MEDIUM",
                        category="Tampered / Modified Standard AES S-Box",
                        detail=f"Berbeda pada {len(best_diff)} indeks dari {ref_name}: {best_diff[:16]}",
                        attack_hint="Periksa apakah modifikasi disengaja sebagai backdoor (bias DDT/LAT lokal atau kolisi).",
                    )
                )

    # 2. Cek bijektivitas, invers, dan bit degenerat
    unique_vals = set(sbox)
    bijective = (n == m) and (len(unique_vals) == size)
    is_identity = (n == m) and all(y == x for x, y in enumerate(sbox))
    is_involution = bijective and all(sbox[sbox[x]] == x for x in range(size))

    if inv_sbox is not None:
        if len(inv_sbox) != out_size or not all(inv_sbox[y] == x for x, y in enumerate(sbox)):
            vulns.append(
                Vulnerability(
                    severity="CRITICAL",
                    category="Inverse S-Box Mismatch",
                    detail="inv_sbox[sbox[x]] != x pada satu atau lebih indeks.",
                    attack_hint="Fungsi dekripsi tidak konsisten dengan enkripsi; cek kemungkinan bug implementasi di chall.",
                )
            )

    if not bijective and n == m:
        missing = size - len(unique_vals)
        vulns.append(
            Vulnerability(
                severity="CRITICAL",
                category="Non-Bijective S-Box (Collision)",
                detail=f"Hanya menghasilkan {len(unique_vals)}/{size} nilai unik ({missing} nilai hilang).",
                attack_hint="Entropi menyusut tiap ronde; banyak plaintext memetakan ke ciphertext sama / tidak invertibel.",
            )
        )

    or_all = 0
    and_all = out_size - 1
    for y in sbox:
        or_all |= y
        and_all &= y
    const_bits = [j for j in range(m) if not ((or_all >> j) & 1) or ((and_all >> j) & 1)]
    if const_bits:
        vulns.append(
            Vulnerability(
                severity="CRITICAL",
                category="Constant Output Bit(s)",
                detail=f"Bit output konstan pada posisi: {const_bits}.",
                attack_hint="Output selalu tetap 0 atau 1 pada bit tersebut; eliminasi langsung ruang state/kunci.",
            )
        )

    # 3. Cek afine penuh & identitas
    is_affine = _is_affine(sbox, n)
    if is_identity:
        vulns.append(
            Vulnerability(
                severity="CRITICAL",
                category="Identity S-Box (No Confusion)",
                detail="S(x) = x untuk seluruh input.",
                attack_hint="Seluruh cipher menjadi transformasi linear di F_2; pulihkan kunci via Gaussian elimination.",
            )
        )
    elif is_affine:
        vulns.append(
            Vulnerability(
                severity="CRITICAL",
                category="Fully Affine / Linear S-Box",
                detail=f"S(x) = A*x ^ 0x{sbox[0]:02x} atas F_2 (derajat aljabar <= 1).",
                attack_hint="Seluruh ronde SPN tereduksi menjadi satu sistem linear C = M*P ^ N*K ^ c; pecahkan via Gaussian elimination.",
            )
        )

    # 4. DDT (Differential Uniformity)
    ddt_max = 0
    top_diffs: list[tuple[int, int, int]] = []
    for dx in range(1, size):
        counts = [0] * out_size
        for x in range(size):
            counts[sbox[x] ^ sbox[x ^ dx]] += 1
        local_max = max(counts)
        if local_max > ddt_max:
            ddt_max = local_max
            top_diffs = [(local_max, dx, dy) for dy, c in enumerate(counts) if c == local_max][:5]
        elif local_max == ddt_max and len(top_diffs) < 5:
            for dy, c in enumerate(counts):
                if c == local_max and len(top_diffs) < 5:
                    top_diffs.append((local_max, dx, dy))
    ddt_max_prob = ddt_max / size

    if ddt_max == size and not is_affine:
        vulns.append(
            Vulnerability(
                severity="CRITICAL",
                category="Probability-1 Differential (Linear Structure)",
                detail=f"Terdapat diferensial deterministik (prob 1.0): {[(hex(dx), hex(dy)) for _, dx, dy in top_diffs[:3]]}.",
                attack_hint="Gunakan Differential Cryptanalysis dengan trail deterministik untuk menembus banyak ronde.",
            )
        )
    elif not is_affine:
        # Threshold disesuaikan ukuran blok (AES 8-bit: delta=4; random 8-bit: ~10-12; optimal 4-bit: delta=4)
        high_ddt = (n >= 8 and ddt_max >= 16) or (n < 8 and ddt_max_prob >= 0.5)
        med_ddt = (n >= 8 and 8 <= ddt_max < 16) or (n < 8 and ddt_max_prob >= 0.375)
        if high_ddt:
            vulns.append(
                Vulnerability(
                    severity="HIGH",
                    category="Weak Differential Uniformity",
                    detail=f"delta = {ddt_max} (prob = {ddt_max_prob:.4f}), contoh (dx, dy): "
                           f"{[(hex(dx), hex(dy)) for _, dx, dy in top_diffs[:3]]}.",
                    attack_hint="Rentan Differential Cryptanalysis; bangun differential trail dari pasangan (dx, dy) terkuat.",
                )
            )
        elif med_ddt:
            vulns.append(
                Vulnerability(
                    severity="MEDIUM",
                    category="Sub-optimal Differential Uniformity",
                    detail=f"delta = {ddt_max} (prob = {ddt_max_prob:.4f}, standar AES = 4).",
                    attack_hint="Umum pada S-box acak (random permutation 8-bit biasanya delta ~10-12); periksa apakah jumlah ronde dikurangi.",
                )
            )

    # 5. LAT & Nonlinearity (Fast Walsh-Hadamard Transform)
    max_walsh = 0
    top_lat: list[tuple[int, int, int]] = []
    for b in range(1, out_size):
        arr = [1 - 2 * ((b & y).bit_count() & 1) for y in sbox]
        h = 1
        while h < size:
            step = h << 1
            for i in range(0, size, step):
                for j in range(i, i + h):
                    u = arr[j]
                    v = arr[j + h]
                    arr[j] = u + v
                    arr[j + h] = u - v
            h = step

        for a, w in enumerate(arr):
            aw = abs(w)
            if aw > max_walsh:
                max_walsh = aw
                top_lat = [(aw, a, b)]
            elif aw == max_walsh and len(top_lat) < 5:
                top_lat.append((aw, a, b))

    nonlinearity = (size >> 1) - (max_walsh >> 1)
    lat_max_bias = max_walsh / (2 * size)

    if not is_affine:
        if nonlinearity == 0:
            vulns.append(
                Vulnerability(
                    severity="CRITICAL",
                    category="Exact Affine Component (NL = 0)",
                    detail=f"Terdapat mask (a, b) dengan korelasi 100%: {[(hex(a), hex(b)) for _, a, b in top_lat[:3]]}.",
                    attack_hint="Kombinasi linear <b, S(x)> persis sama dengan <a, x> ^ c; eksploitable via Linear Cryptanalysis eksak.",
                )
            )
        elif (n == 8 and nonlinearity < 92) or (n != 8 and lat_max_bias >= 0.25):
            vulns.append(
                Vulnerability(
                    severity="HIGH",
                    category="Low Nonlinearity (High Linear Bias)",
                    detail=f"NL = {nonlinearity}, bias = {lat_max_bias:.4f}, top (a, b): "
                           f"{[(hex(a), hex(b)) for _, a, b in top_lat[:3]]}.",
                    attack_hint="Rentan Linear Cryptanalysis (Matsui); kumpulkan pasangan (P, C) sebesar O(bias^-2).",
                )
            )
        elif n == 8 and nonlinearity < 104:
            vulns.append(
                Vulnerability(
                    severity="MEDIUM",
                    category="Sub-optimal Nonlinearity",
                    detail=f"NL = {nonlinearity} (standar AES = 112, random permutation 8-bit ~94-98).",
                    attack_hint="Perlu dicek bersama jumlah ronde; biasanya menandakan S-box random bukan konstruksi invers GF(2^8).",
                )
            )

    # 6. Derajat Aljabar atas F_2 (Fast Mobius Transform)
    anf = list(sbox)
    for i in range(n):
        step = 1 << i
        for mask in range(size):
            if mask & step:
                anf[mask] ^= anf[mask ^ step]

    by_deg: list[list[int]] = [[] for _ in range(n + 1)]
    for u, coeff in enumerate(anf):
        if coeff:
            by_deg[u.bit_count()].append(coeff)

    alg_deg_max = max((d for d in range(n + 1) if by_deg[d]), default=0)
    alg_deg_min = n
    min_deg_mask = 1
    for b in range(1, out_size):
        deg_b = 0
        for d in range(n, 0, -1):
            if any(((c & b).bit_count() & 1) for c in by_deg[d]):
                deg_b = d
                break
        if deg_b < alg_deg_min:
            alg_deg_min = deg_b
            min_deg_mask = b

    if not is_affine and ((n >= 8 and alg_deg_min <= 3) or (4 <= n < 8 and alg_deg_min <= 1)):
        vulns.append(
            Vulnerability(
                severity="HIGH",
                category="Low Algebraic Degree over F_2",
                detail=f"Derajat minimum komponen = {alg_deg_min} (mask b = 0x{min_deg_mask:02x}), maksimum = {alg_deg_max}.",
                attack_hint="Rentan Higher-Order Differential, Cube Attack, atau Algebraic Attack (linearization / Groebner basis).",
            )
        )

    # 7. Interpolasi Polinomial Univariat atas GF(2^8)
    uni_deg: int | None = None
    uni_terms: int | None = None
    if n == 8 and m == 8:
        uni_poly = gf256_univariate_poly(sbox)
        uni_terms = len(uni_poly)
        uni_deg = max(uni_poly.keys(), default=0)
        if not is_affine and (uni_deg <= 16 or uni_terms <= 3):
            vulns.append(
                Vulnerability(
                    severity="HIGH",
                    category="Low-Degree or Sparse GF(2^8) Polynomial",
                    detail=f"Polinomial univariat atas GF(2^8) berderajat {uni_deg} dengan hanya {uni_terms} suku tak-nol.",
                    attack_hint="Rentan Interpolation Attack (Jakobsen-Knudsen), mis. S(x) = x^-1 tanpa affine transform atau power map x^d.",
                )
            )

    # 8. SAC & Unused Input Bits
    sac_max_dev = 0.0
    unused_in_bits: list[int] = []
    for i in range(n):
        bit_i = 1 << i
        changed_any = False
        bit_counts = [0] * m
        for x in range(size):
            diff = sbox[x] ^ sbox[x ^ bit_i]
            if diff:
                changed_any = True
                for j in range(m):
                    if (diff >> j) & 1:
                        bit_counts[j] += 1
        if not changed_any:
            unused_in_bits.append(i)
        for c in bit_counts:
            dev = abs(c / size - 0.5)
            if dev > sac_max_dev:
                sac_max_dev = dev

    if unused_in_bits:
        vulns.append(
            Vulnerability(
                severity="CRITICAL",
                category="Unused Input Bit(s)",
                detail=f"Bit input tidak memengaruhi output sama sekali: {unused_in_bits}.",
                attack_hint="Bit kunci yang masuk ke posisi input tersebut menjadi tidak relevan / bebas ditebak.",
            )
        )
    elif not is_affine and sac_max_dev >= 0.25:
        vulns.append(
            Vulnerability(
                severity="MEDIUM",
                category="Weak Strict Avalanche Criterion (SAC)",
                detail=f"Deviasi SAC maksimum = {sac_max_dev:.4f} (ideal 0.0, AES <= 0.0625).",
                attack_hint="Difusi bit lemah; korelasi tinggi antara bit input dan bit output tertentu.",
            )
        )

    # 9. Fixed Points, Opposite Fixed Points, dan Siklus
    mask_all = size - 1
    fixed_points = [x for x, y in enumerate(sbox) if y == x] if n == m else []
    opp_fixed_points = [x for x, y in enumerate(sbox) if y == (x ^ mask_all)] if n == m else []

    if len(fixed_points) >= max(4, size // 32) and not is_identity:
        vulns.append(
            Vulnerability(
                severity="MEDIUM",
                category="Excessive Fixed Points",
                detail=f"Ditemukan {len(fixed_points)} fixed points (S(x) = x): {[hex(x) for x in fixed_points[:8]]}.",
                attack_hint="Cek potensi invariant subspace / fixed-point propagation jika key schedule lemah.",
            )
        )

    cycle_lengths: list[int] = []
    if bijective:
        visited = [False] * size
        for x in range(size):
            if not visited[x]:
                cur = x
                length = 0
                while not visited[cur]:
                    visited[cur] = True
                    cur = sbox[cur]
                    length += 1
                cycle_lengths.append(length)
        cycle_lengths.sort(reverse=True)

    report = SBoxReport(
        in_bits=n,
        out_bits=m,
        standard_status=standard_status,
        bijective=bijective,
        is_identity=is_identity,
        is_affine=is_affine,
        is_involution=is_involution,
        ddt_max=ddt_max,
        ddt_max_prob=ddt_max_prob,
        top_differentials=top_diffs,
        nonlinearity=nonlinearity,
        lat_max_walsh=max_walsh,
        lat_max_bias=lat_max_bias,
        top_linear_masks=top_lat,
        alg_deg_min_component=alg_deg_min,
        alg_deg_max=alg_deg_max,
        min_deg_mask=min_deg_mask,
        sac_max_dev=sac_max_dev,
        fixed_points=fixed_points,
        opposite_fixed_points=opp_fixed_points,
        cycle_lengths=cycle_lengths,
        univariate_deg=uni_deg,
        univariate_terms=uni_terms,
        aes_diff_indices=aes_diff_indices,
        vulnerabilities=vulns,
    )
    if verbose:
        print(report.summary())
    return report

def _main() -> None:
    import argparse

    parser = argparse.ArgumentParser(description="Bocchi ASCII CTF signature & progress bar")
    parser.add_argument(
        "args",
        nargs="*",
        help="Optional [character] [flag] or just [flag]",
    )
    parser.add_argument(
        "-c", "--character",
        type=str.lower,
        choices=list(_ART),
        default=None,
        help="Character portrait to display (default: bocchi)",
    )
    parser.add_argument("-w", "--width", type=int, default=60, help="Width in columns (24-96)")
    parser.add_argument(
        "-m", "--message",
        default=None,
        help="Custom speech bubble text (use \\n for line breaks, '' to hide)",
    )
    color_group = parser.add_mutually_exclusive_group()
    color_group.add_argument("--color", dest="color", action="store_true", default=None)
    color_group.add_argument("--no-color", dest="color", action="store_false")
    parser.add_argument("--list", action="store_true", help="List available characters and exit")
    parser.add_argument("--demo", action="store_true", help="Run a live progress bar demo")

    parsed = parser.parse_args()
    if parsed.list:
        print(", ".join(_ART))
        return

    character = parsed.character
    flag = "crypto{ASCII_pr1nt4bl3}"
    pos = parsed.args

    if len(pos) > 2:
        parser.error("expected at most 2 positional arguments: [character] [flag]")
    elif len(pos) == 2:
        if character is not None:
            parser.error("character specified both positionally and via -c/--character")
        character, flag = pos[0], pos[1]
    elif len(pos) == 1:
        if character is None and pos[0].lower() in _ART:
            character = pos[0]
        else:
            flag = pos[0]

    chosen = character or "bocchi"
    if parsed.demo:
        demo_w = parsed.width if "--width" in _sys.argv or "-w" in _sys.argv else 32
        for _ in progress(
            range(100),
            desc="solving",
            character=chosen,
            width=demo_w,
            color=parsed.color,
            clear=True,
        ):
            _time.sleep(0.03)
        solved(flag, chosen, width=parsed.width, color=parsed.color)
        return

    message = parsed.message.replace("\\n", "\n") if parsed.message is not None else None
    solved(
        flag,
        chosen,
        width=parsed.width,
        color=parsed.color,
        message=message,
    )

if __name__ == "__main__":
    _main()