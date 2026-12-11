#![allow(unused_assignments)]  // Phase 8: ground-faithful parser/hash dead stores preserved
#![allow(dead_code)]  // Phase 8: structural port — ground-faithful fields/methods not all wired yet
// ftp_parse - ported from service_inspectors/ftp_telnet/ftp_parse.cc (658 L)
// Original: 658 lines, md5: f9326a556292a5c0646e72d662603f8b @ fe29cbe7403a
//
// The FTP config parser: cmd_validity format trees, date validation trees, and
// the allow_bounce configuration entry point.
//
// Deviations (documented):
// - ground mystrtok/NextToken (cc:107-:122) use a static char* cursor with a
//   maxToken bound that is never assigned in this translation unit; the Rust
//   ParserCursor is an index cursor over a byte slice with identical semantics.
// - ground FTP_PARAM_FMT is a snort_calloc'd linked list (prev/next/optional_fmt/
//   choices pointers). The Rust FtpParamFmt seat (ftpp_ui_config.rs) carries only
//   type + optional, so this file carries an arena-based tree (FtpParamTree with
//   index handles) mirroring the ground links one-for-one; indices stand in for
//   pointers.
// - ground FTP_DATE_FMT has no full Rust owner; the date tree lands as a local
//   Box-based DateNode seat. ground's prev pointer is written but never read in
//   this translation unit, so it is omitted.
// - ground FTP_PARAM_FMT.format is a union (chars_allowed / date_fmt / literal);
//   the Rust FtpParamFormat enum stands in one-for-one.
// - ground FTP_CMD_CONF has no check_validity/param_format fields on the Rust
//   seat, so ProcessFTPCmdValidity returns the built tree through an out
//   parameter instead of attaching it (cc:619-:625).
// - ground FTP_SERVER_PROTO_CONF/FTP_CLIENT_PROTO_CONF have no cmd_lookup/
//   bounce_lookup fields on the Rust seats; the lookup handles are passed in by
//   the caller.
// - ground ParseError (cc:418, cc:652) has no free-function Rust owner; the two
//   call sites become comments.
// - ground ProcessFTPAllowBounce derives len from the address argument; the Rust
//   port derives it from addr.len(). ground's FTP_BOUNCE_TO.ip is an SfIp value;
//   the Rust seat carries Vec<u8>, so the SfIp is built, then its bytes stored.
// - cc:472 format.chars_allowed and cc:510 format.literal have no union on the
//   ftpp_ui_config.rs FtpParamFmt seat; the char bit mask and literal bytes are
//   computed and stored on the local FtpParamFormat union stand-in instead.
// - cc:475-:476 the ground computes (1 << (bitNum-1)) for bitNum==0 too, which
//   is C undefined behavior (shift by -1); the Rust port skips bitNum==0.
// - cc:470/cc:483 a null NextToken result would deref null in ground; the Rust
//   port returns FTPP_INVALID_ARG instead.
// - cc:487-:493 on a date parse error ground prints *format, which the default
//   case (cc:323-:325) left pointing at the whole token; the Rust port prints
//   the same slice.

use crate::service_inspectors::ftp_telnet::ftp_bounce_lookup::{
    ftp_bounce_lookup_add, BounceLookup, FtpBounceTo,
};
use crate::service_inspectors::ftp_telnet::ftp_cmd_lookup::{
    ftp_cmd_lookup_add, ftp_cmd_lookup_find, CmdLookup,
};
use crate::service_inspectors::ftp_telnet::ftp_print::FtpServerProtoConf;
use crate::service_inspectors::ftp_telnet::ftpp_ui_config::{FtpCmdConf, FtpParamType};
use crate::sfip::sf_ip::SfIp;
use crate::sfip::sf_returns::{AF_INET, AF_INET6};

// ---- ground ftpp_return_codes.h — codes used by this file ----

/// ground FTPP_SUCCESS (ftpp_return_codes.h:85).
pub const FTPP_SUCCESS: i32 = 0;
/// ground FTPP_OR_FOUND (ftpp_return_codes.h:105).
pub const FTPP_OR_FOUND: i32 = 100;
/// ground FTPP_OPT_END_FOUND (ftpp_return_codes.h:106).
pub const FTPP_OPT_END_FOUND: i32 = 101;
/// ground FTPP_CHOICE_END_FOUND (ftpp_return_codes.h:107).
pub const FTPP_CHOICE_END_FOUND: i32 = 102;
/// ground FTPP_FATAL_ERR (ftpp_return_codes.h:112).
pub const FTPP_FATAL_ERR: i32 = -1;
/// ground FTPP_INVALID_ARG (ftpp_return_codes.h:113).
pub const FTPP_INVALID_ARG: i32 = -2;

// ---- ground ftp_parse.h — section keywords (ftp_parse.h:35-:38) ----

/// ground TELNET (ftp_parse.h:35).
pub const TELNET: &str = "telnet";
/// ground FTP (ftp_parse.h:36).
pub const FTP: &str = "ftp";
/// ground CLIENT (ftp_parse.h:37).
pub const CLIENT: &str = "client";
/// ground SERVER (ftp_parse.h:38).
pub const SERVER: &str = "server";

// ---- ground ftp_parse.h — format tokens (ftp_parse.h:43-:54) ----

/// ground START_CMD_FORMAT (ftp_parse.h:43).
pub const START_CMD_FORMAT: &str = "<";
/// ground END_CMD_FORMAT (ftp_parse.h:44).
pub const END_CMD_FORMAT: &str = ">";
/// ground F_INT (ftp_parse.h:45).
pub const F_INT: &str = "int";
/// ground F_NUMBER (ftp_parse.h:46).
pub const F_NUMBER: &str = "number";
/// ground F_CHAR (ftp_parse.h:47).
pub const F_CHAR: &str = "char";
/// ground F_DATE (ftp_parse.h:48).
pub const F_DATE: &str = "date";
/// ground F_LITERAL (ftp_parse.h:49).
pub const F_LITERAL: u8 = b'\'';
/// ground F_STRING (ftp_parse.h:50).
pub const F_STRING: &str = "string";
/// ground F_STRING_FMT (ftp_parse.h:51) — defined in ground, unused in this TU.
pub const F_STRING_FMT: &str = "formatted_string";
/// ground F_HOST_PORT (ftp_parse.h:52).
pub const F_HOST_PORT: &str = "host_port";
/// ground F_LONG_HOST_PORT (ftp_parse.h:53).
pub const F_LONG_HOST_PORT: &str = "long_host_port";
/// ground F_EXTD_HOST_PORT (ftp_parse.h:54).
pub const F_EXTD_HOST_PORT: &str = "extd_host_port";

// ---- ground ftp_parse.cc — separators and keywords (cc:43-:55) ----

/// ground CONF_SEPARATORS (cc:43).
pub const CONF_SEPARATORS: &[u8] = b" \n";
/// ground ALLOW_BOUNCE (cc:45).
pub const ALLOW_BOUNCE: &str = "bounce_to";
/// ground CMD_VALIDITY (cc:46).
pub const CMD_VALIDITY: &str = "cmd_validity";

/// ground START_OPT_FMT (cc:51).
pub const START_OPT_FMT: &[u8] = b"[";
/// ground END_OPT_FMT (cc:52).
pub const END_OPT_FMT: &[u8] = b"]";
/// ground START_CHOICE_FMT (cc:53).
pub const START_CHOICE_FMT: &[u8] = b"{";
/// ground END_CHOICE_FMT (cc:54).
pub const END_CHOICE_FMT: &[u8] = b"}";
/// ground OR_FMT (cc:55).
pub const OR_FMT: &[u8] = b"|";

// ---- ground cc:105-:122 — token cursor ----

/// ground maxToken (cc:105) is a static that is never assigned in this
/// translation unit, so the NextToken bound check (cc:118-:119) never fires;
/// the Rust cursor simply returns None at end-of-buffer.
///
/// ground mystrtok/NextToken (cc:107-:122) — whitespace-delimited token cursor.
#[derive(Debug)]
pub struct ParserCursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> ParserCursor<'a> {
    /// ground mystrtok(buf, CONF_SEPARATORS) — arm the cursor (cc:573).
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// ground NextToken(CONF_SEPARATORS) — next token, or None at end.
    pub fn next_token(&mut self) -> Option<&'a [u8]> {
        while self.pos < self.buf.len() && CONF_SEPARATORS.contains(&self.buf[self.pos]) {
            self.pos += 1;
        }
        if self.pos >= self.buf.len() {
            return None;
        }
        let start = self.pos;
        while self.pos < self.buf.len() && !CONF_SEPARATORS.contains(&self.buf[self.pos]) {
            self.pos += 1;
        }
        Some(&self.buf[start..self.pos])
    }
}

// ---- ground FTP_DATE_FMT — local Box-based tree seat ----

/// ground FTP_DATE_FMT (ftpp_ui_config.h) — date validation node.
/// Deviation: ground's prev pointer is write-only in this translation unit,
/// so it is omitted.
#[derive(Debug, Default)]
pub struct DateNode {
    /// ground FTP_DATE_FMT.format_string.
    pub format_string: Option<String>,
    /// ground FTP_DATE_FMT.empty.
    pub empty: bool,
    /// ground FTP_DATE_FMT.optional.
    pub optional: Option<Box<DateNode>>,
    /// ground FTP_DATE_FMT.next.
    pub next: Option<Box<DateNode>>,
    /// ground FTP_DATE_FMT.next_a.
    pub next_a: Option<Box<DateNode>>,
    /// ground FTP_DATE_FMT.next_b.
    pub next_b: Option<Box<DateNode>>,
}

/// ground FTP_PARAM_FMT.format union — chars_allowed / date_fmt / literal.
#[derive(Debug, Default)]
pub enum FtpParamFormat {
    /// Empty union member (ground has no "unset" state; this stands in for a
    /// freshly calloc'd node).
    #[default]
    None,
    /// ground FTP_PARAM_FMT.format.chars_allowed (cc:472).
    CharsAllowed(u32),
    /// ground FTP_PARAM_FMT.format.date_fmt (cc:486).
    Date(Box<DateNode>),
    /// ground FTP_PARAM_FMT.format.literal (cc:510-:512).
    Literal(Vec<u8>),
}

// ---- ground FTP_PARAM_FMT — arena-based tree (deviation: linked-list seat) ----

/// ground FTP_PARAM_FMT record (ftpp_ui_config.h) — one arena node.
#[derive(Debug, Default)]
pub struct FtpParamNodeRec {
    /// ground FTP_PARAM_FMT.type.
    pub r#type: FtpParamType,
    /// ground FTP_PARAM_FMT.optional.
    pub optional: bool,
    /// ground FTP_PARAM_FMT.prev_optional (cc:394, cc:449).
    pub prev_optional: bool,
    /// ground FTP_PARAM_FMT.prev_param_fmt.
    pub prev_param_fmt: Option<usize>,
    /// ground FTP_PARAM_FMT.next_param_fmt.
    pub next_param_fmt: Option<usize>,
    /// ground FTP_PARAM_FMT.optional_fmt.
    pub optional_fmt: Option<usize>,
    /// ground FTP_PARAM_FMT.choices + numChoices (numChoices == choices.len()).
    pub choices: Vec<usize>,
    /// ground FTP_PARAM_FMT.format union.
    pub format: FtpParamFormat,
}

/// ground FTP_PARAM_FMT tree — the snort_calloc'd node pool.
#[derive(Debug, Default)]
pub struct FtpParamTree {
    /// Arena of ground FTP_PARAM_FMT nodes; indices stand in for pointers.
    pub nodes: Vec<FtpParamNodeRec>,
}

impl FtpParamTree {
    /// ground snort_calloc(sizeof(FTP_PARAM_FMT)) — allocate a fresh node.
    fn alloc(&mut self) -> usize {
        self.nodes.push(FtpParamNodeRec::default());
        self.nodes.len() - 1
    }
}

/// ground strncpy(curr_format, start_ch, curr_len) — slice copy (cc:219 etc.).
fn date_slice(bytes: &[u8], start: usize, len: usize) -> String {
    String::from_utf8_lossy(&bytes[start..start + len]).into_owned()
}

// ---- ground cc:124-:162 — SetOptionalsNext ----

/// ground SetOptionalsNext (cc:126-:162) — recursively update the next value
/// for nodes in the FTP parameter validation tree.
pub fn set_optionals_next(
    tree: &mut FtpParamTree,
    this: Option<usize>,
    next: Option<usize>,
    choices: Option<&[usize]>,
) {
    // ground cc:130-:131: if (!ThisFmt) return;
    let Some(idx) = this else { return };

    if tree.nodes[idx].optional {
        // ground cc:135-:136: recurse into next_param_fmt.
        if let Some(nxt) = tree.nodes[idx].next_param_fmt {
            set_optionals_next(tree, Some(nxt), next, choices);
        } else {
            // ground cc:140-:149: link next_param_fmt; copy the choices block.
            tree.nodes[idx].next_param_fmt = next;
            if let Some(ch) = choices {
                if !ch.is_empty() {
                    tree.nodes[idx].choices = ch.to_vec();
                }
            }
        }
    } else {
        // ground cc:154-:155: SetOptionalsNext(optional_fmt, next_param_fmt,
        //     choices, numChoices) — pass this node's own choices block.
        let opt = tree.nodes[idx].optional_fmt;
        let nxt = tree.nodes[idx].next_param_fmt;
        let ch = tree.nodes[idx].choices.clone();
        set_optionals_next(tree, opt, nxt, Some(&ch));

        // ground cc:157-:158: recurse into each choice with ThisFmt as next.
        for &c in &ch {
            set_optionals_next(tree, Some(c), Some(idx), Some(&ch));
        }

        // ground cc:160: SetOptionalsNext(next_param_fmt, ThisFmt, choices, numChoices)
        set_optionals_next(tree, nxt, Some(idx), Some(&ch));
    }
}

// ---- ground cc:164-:339 — ProcessDateFormat ----

/// ground ProcessDateFormat (cc:180-:339) — sets the value for nodes in the
/// FTP date validation tree.
///
/// ground signature: static int ProcessDateFormat(FTP_DATE_FMT* dateFmt,
///     FTP_DATE_FMT* LastNonOptFmt, char** format)
///
/// Rust mapping: `bytes`/`pos` replace the char** format cursor (pos is updated
/// on exit, matching ground's *format = curr_ch); LastNonOptFmt only feeds the
/// write-only prev links and is dropped.
pub fn process_date_format(cur: &mut DateNode, bytes: &[u8], pos: &mut usize) -> i32 {
    // ground cc:191-:192: if (!dateFmt) return FTPP_INVALID_ARG — &mut is never null.
    // ground cc:194-:195: if (!format || !*format) return FTPP_INVALID_ARG.
    if *pos >= bytes.len() {
        return FTPP_INVALID_ARG;
    }

    // ground cc:197: start_ch = curr_ch = *format.
    let mut curr_len = 0usize;
    let mut start_ch = *pos;

    // ground cc:199-:327: while (*curr_ch != '\0').
    while *pos < bytes.len() {
        match bytes[*pos] {
            // ground cc:203-:210: 'n', 'C', '+', '-', '.' — count literal chars.
            b'n' | b'C' | b'+' | b'-' | b'.' => {
                curr_len += 1;
                *pos += 1;
            }
            // ground cc:211-:234: '[' — optional section.
            b'[' => {
                *pos += 1;
                if curr_len > 0 {
                    // ground cc:215-:224: OptFmt + format_string copy + recurse.
                    let mut opt = DateNode::default();
                    cur.format_string = Some(date_slice(bytes, start_ch, curr_len));
                    curr_len = 0;
                    let i_ret = process_date_format(&mut opt, bytes, pos);
                    if i_ret != FTPP_SUCCESS {
                        // ground cc:226-:231: free OptFmt + curr_format, return.
                        // Deviation: ground links OptFmt before recursing and frees
                        // it on error (leaving a dangling optional pointer on the
                        // abandoned tree); Rust assigns only on success.
                        return i_ret;
                    }
                    cur.optional = Some(Box::new(opt));
                }
                // ground cc:233: start_ch = curr_ch.
                start_ch = *pos;
            }
            // ground cc:235-:245: ']' — close optional.
            b']' => {
                *pos += 1;
                if curr_len > 0 {
                    cur.format_string = Some(date_slice(bytes, start_ch, curr_len));
                }
                // ground cc:243-:244: *format = curr_ch; return SUCCESS.
                return FTPP_SUCCESS;
            }
            // ground cc:246-:288: '{' — OR branch: next_a, next_b, next.
            b'{' => {
                *pos += 1;
                if curr_len > 0 {
                    // ground cc:252-:258.
                    cur.format_string = Some(date_slice(bytes, start_ch, curr_len));
                    curr_len = 0;
                } else {
                    // ground cc:259-:262: empty branch.
                    cur.empty = true;
                }
                // ground cc:263-:269: NewFmt -> next_a, recurse.
                let mut next_a = DateNode::default();
                let i_ret = process_date_format(&mut next_a, bytes, pos);
                if i_ret != FTPP_SUCCESS {
                    return i_ret;
                }
                cur.next_a = Some(Box::new(next_a));
                // ground cc:270-:277: NewFmt -> next_b, recurse.
                let mut next_b = DateNode::default();
                let i_ret = process_date_format(&mut next_b, bytes, pos);
                if i_ret != FTPP_SUCCESS {
                    return i_ret;
                }
                cur.next_b = Some(Box::new(next_b));
                // ground cc:279-:286: NewFmt -> next, recurse.
                let mut next = DateNode::default();
                let i_ret = process_date_format(&mut next, bytes, pos);
                if i_ret != FTPP_SUCCESS {
                    return i_ret;
                }
                cur.next = Some(Box::new(next));
            }
            // ground cc:289-:305: '}' — close OR.
            b'}' => {
                *pos += 1;
                if curr_len > 0 {
                    cur.format_string = Some(date_slice(bytes, start_ch, curr_len));
                } else {
                    cur.empty = true;
                }
                // ground cc:296/302: *format = curr_ch; return SUCCESS.
                return FTPP_SUCCESS;
            }
            // ground cc:306-:322: '|' — OR separator.
            b'|' => {
                *pos += 1;
                if curr_len > 0 {
                    cur.format_string = Some(date_slice(bytes, start_ch, curr_len));
                } else {
                    cur.empty = true;
                }
                // ground cc:313/319: *format = curr_ch; return SUCCESS.
                return FTPP_SUCCESS;
            }
            // ground cc:323-:325: "Uh, shouldn't get this."
            _ => return FTPP_INVALID_ARG,
        }
    }

    // ground cc:329-:334: trailing literal segment.
    if curr_len > 0 {
        cur.format_string = Some(date_slice(bytes, start_ch, curr_len));
    }

    // ground cc:336-:338: "Should've closed all options & ORs".
    FTPP_SUCCESS
}

// ---- ground cc:341-:540 — DoNextFormat ----

/// ground DoNextFormat (cc:356-:540) — processes the next FTP parameter
/// validation node.
///
/// ground signature: static int DoNextFormat(FTP_PARAM_FMT* ThisFmt, int
///     allocated, char* ErrorString, int ErrStrLen)
fn do_next_format(
    tree: &mut FtpParamTree,
    this: usize,
    allocated: bool,
    err: &mut String,
    cur: &mut ParserCursor,
) -> i32 {
    // ground cc:361-:364: fmt = NextToken; if (!fmt) return FTPP_INVALID_ARG.
    let Some(fmt) = cur.next_token() else {
        return FTPP_INVALID_ARG;
    };

    // ground cc:366-:369: '>' — end of command format.
    if fmt == END_CMD_FORMAT.as_bytes() {
        return FTPP_SUCCESS;
    }
    // ground cc:371-:374: '|' — OR found.
    if fmt == OR_FMT {
        return FTPP_OR_FOUND;
    }
    // ground cc:376-:379: ']' — optional end.
    if fmt == END_OPT_FMT {
        return FTPP_OPT_END_FOUND;
    }
    // ground cc:381-:384: '}' — choice end.
    if fmt == END_CHOICE_FMT {
        return FTPP_CHOICE_END_FOUND;
    }

    // ground cc:386-:404: '[' — start optional.
    if fmt == START_OPT_FMT {
        let next_fmt = tree.alloc();
        // ground cc:389-:391: optional_fmt link + optional + prev.
        tree.nodes[this].optional_fmt = Some(next_fmt);
        tree.nodes[next_fmt].optional = true;
        tree.nodes[next_fmt].prev_param_fmt = Some(this);
        // ground cc:393-:394: prev_optional.
        if tree.nodes[this].optional {
            tree.nodes[next_fmt].prev_optional = true;
        }

        let i_ret = do_next_format(tree, next_fmt, true, err, cur);
        // ground cc:398-:401.
        if i_ret != FTPP_OPT_END_FOUND {
            return FTPP_INVALID_ARG;
        }
        return do_next_format(tree, this, false, err, cur);
    }

    // ground cc:406-:441: '{' — start choice list.
    if fmt == START_CHOICE_FMT {
        // ground cc:408-:433: do/while growing the choices block. Deviation:
        // ground's tmpChoices realloc + memcpy (cc:411-:428) and its explicit
        // ParseError range check (cc:417-:418) are replaced by Vec::push.
        let mut i_ret;
        loop {
            let next_fmt = tree.alloc();
            tree.nodes[this].choices.push(next_fmt);
            tree.nodes[next_fmt].prev_param_fmt = Some(this);
            i_ret = do_next_format(tree, next_fmt, true, err, cur);
            if i_ret != FTPP_OR_FOUND {
                break;
            }
        }
        // ground cc:435-:438.
        if i_ret != FTPP_CHOICE_END_FOUND {
            return FTPP_INVALID_ARG;
        }
        return do_next_format(tree, this, false, err, cur);
    }

    // ground cc:443-:454: allocate NextFmt, or reuse ThisFmt when already allocated.
    let next_fmt = if !allocated {
        let n = tree.alloc();
        tree.nodes[n].prev_param_fmt = Some(this);
        tree.nodes[this].next_param_fmt = Some(n);
        // ground cc:448-:449: prev_optional.
        if tree.nodes[this].optional {
            tree.nodes[n].prev_optional = true;
        }
        n
    } else {
        this
    };

    // ground cc:460-:537: type and format dispatch.
    if fmt == F_INT.as_bytes() {
        // ground cc:460-:463.
        tree.nodes[next_fmt].r#type = FtpParamType::Int;
    } else if fmt == F_NUMBER.as_bytes() {
        // ground cc:464-:467.
        tree.nodes[next_fmt].r#type = FtpParamType::Number;
    } else if fmt == F_CHAR.as_bytes() {
        // ground cc:468-:479.
        // Deviation: ground cc:470 can return null and cc:473 would deref null.
        let Some(chars_allowed) = cur.next_token() else {
            return FTPP_INVALID_ARG;
        };
        tree.nodes[next_fmt].r#type = FtpParamType::Char;
        // ground cc:472: format.chars_allowed = 0.
        // ground cc:475-:477: bitNum = c & 0x1f; mask |= 1 << (bitNum-1).
        let mut mask: u32 = 0;
        for &c in chars_allowed {
            let bit_num = c & 0x1f;
            // Deviation: ground shifts by -1 when bitNum==0 (UB); skipped here.
            if bit_num > 0 {
                mask |= 1u32 << (bit_num - 1);
            }
        }
        tree.nodes[next_fmt].format = FtpParamFormat::CharsAllowed(mask);
    } else if fmt == F_DATE.as_bytes() {
        // ground cc:480-:495.
        let format_tok = cur.next_token().unwrap_or(&[]);
        tree.nodes[next_fmt].r#type = FtpParamType::Date;
        let mut date_root = DateNode::default();
        let mut pos = 0usize;
        let i_ret = process_date_format(&mut date_root, format_tok, &mut pos);
        if i_ret != FTPP_SUCCESS {
            // ground cc:491-:492: "Illegal format %s for token 'cmd_validity'."
            // Deviation: ground prints *format, which the default-case error
            // path left pointing at the whole token.
            let shown = String::from_utf8_lossy(format_tok).into_owned();
            *err = format!("Illegal format {} for token '{}'.", shown, CMD_VALIDITY);
            return FTPP_INVALID_ARG;
        }
        // ground cc:486: format.date_fmt = DateFmt — the built tree rides the
        // local FtpParamFormat union stand-in.
        tree.nodes[next_fmt].format = FtpParamFormat::Date(Box::new(date_root));
    } else if fmt.first() == Some(&F_LITERAL) {
        // ground cc:496-:513: literal quoted with '.
        let rest = &fmt[1..];
        let len = rest.iter().position(|&c| c == F_LITERAL).filter(|&p| p >= 1);
        let lit = match len {
            Some(p) => &rest[..p],
            None => {
                // ground cc:501-:508: "Illegal format '' for token 'cmd_validity'."
                *err = format!("Illegal format '' for token '{}'.", CMD_VALIDITY);
                return FTPP_INVALID_ARG;
            }
        };
        tree.nodes[next_fmt].r#type = FtpParamType::Literal;
        // ground cc:510-:512: format.literal copy + NUL.
        tree.nodes[next_fmt].format = FtpParamFormat::Literal(lit.to_vec());
    } else if fmt == F_STRING.as_bytes() {
        // ground cc:514-:517.
        tree.nodes[next_fmt].r#type = FtpParamType::Unrestricted;
    } else if fmt == F_HOST_PORT.as_bytes() {
        // ground cc:518-:521.
        tree.nodes[next_fmt].r#type = FtpParamType::HostPort;
    } else if fmt == F_LONG_HOST_PORT.as_bytes() {
        // ground cc:522-:525.
        tree.nodes[next_fmt].r#type = FtpParamType::LongHostPort;
    } else if fmt == F_EXTD_HOST_PORT.as_bytes() {
        // ground cc:526-:529.
        tree.nodes[next_fmt].r#type = FtpParamType::ExtdHostPort;
    } else {
        // ground cc:530-:537: "Illegal format type %s for token 'cmd_validity'."
        let shown = String::from_utf8_lossy(fmt).into_owned();
        *err = format!(
            "Illegal format type {} for token '{}'.",
            shown, CMD_VALIDITY
        );
        return FTPP_INVALID_ARG;
    }

    // ground cc:539: return DoNextFormat(NextFmt, 0, ErrorString, ErrStrLen).
    do_next_format(tree, next_fmt, false, err, cur)
}

// ---- ground cc:542-:628 — ProcessFTPCmdValidity ----

/// ground ProcessFTPCmdValidity (cc:558-:628, declared ftp_parse.h:56) —
/// process the ftp cmd_validity configuration; this sets the FTP command
/// parameter validation tree.
///
/// Deviation: ground attaches the tree via FTPCmd->param_format (cc:625); the
/// Rust FtpCmdConf seat has no such field, so the built tree is returned
/// through `out_tree`.
#[allow(clippy::too_many_arguments)]
pub fn process_ftp_cmd_validity(
    server_conf: &FtpServerProtoConf,
    cmd_lookup: &CmdLookup,
    cmd: &[u8],
    fmt: &[u8],
    err: &mut String,
    out_tree: &mut Option<FtpParamTree>,
) -> i32 {
    // ground cc:566: assert(fmt) — the empty case is handled by the token leg.
    // ground cc:568-:570: char buf[1024]; strncpy(buf, fmt, sizeof(buf));
    //     buf[sizeof(buf)-1] = '\0'.
    let mut buf = fmt.to_vec();
    buf.truncate(1023);

    // ground cc:573: fmt = mystrtok(buf, CONF_SEPARATORS).
    let mut cur = ParserCursor::new(&buf);
    let Some(first) = cur.next_token() else {
        // ground cc:575-:581: "Invalid cmd validity format."
        *err = "Invalid cmd validity format.".to_string();
        return FTPP_FATAL_ERR;
    };

    // ground cc:583-:590: must start with '<'.
    if first != START_CMD_FORMAT.as_bytes() {
        *err = format!(
            "Must start a cmd validity with the '{}' token.",
            START_CMD_FORMAT
        );
        return FTPP_FATAL_ERR;
    }

    // ground cc:592-:593: HeadFmt, type e_head.
    let mut tree = FtpParamTree::default();
    let head = tree.alloc();
    tree.nodes[head].r#type = FtpParamType::Head;

    // ground cc:595: iRet = DoNextFormat(HeadFmt, 0, ErrorString, ErrStrLen).
    let i_ret = do_next_format(&mut tree, head, false, err, &mut cur);

    // ground cc:597-:602: incomplete command — reset the format, fatal.
    if i_ret != FTPP_SUCCESS {
        // cc:600 ftpp_ui_config_reset_ftp_cmd_format(HeadFmt) — the Rust reset
        // seat is a no-op; the arena drops with the tree.
        return FTPP_FATAL_ERR;
    }

    // ground cc:604: SetOptionalsNext(HeadFmt, nullptr, nullptr, 0).
    set_optionals_next(&mut tree, Some(head), None, None);

    // ground cc:606-:607: FTPCmd = ftp_cmd_lookup_find(ServerConf->cmd_lookup, cmd, strlen(cmd), &iRet).
    let (mut ftp_cmd, _find_ret) = ftp_cmd_lookup_find(cmd_lookup, cmd);
    if ftp_cmd.is_none() {
        // ground cc:610-:616: add it to the list. Deviation: ground's flexible
        // cmd_name member (cc:612-:613) has no Rust seat; the lookup stub keys
        // on the bytes directly.
        let mut conf = FtpCmdConf::default();
        // ground cc:615: FTPCmd->max_param_len = ServerConf->def_max_param_len.
        conf.max_param_len = server_conf.def_max_param_len;
        // ground cc:616: ftp_cmd_lookup_add(ServerConf->cmd_lookup, cmd, strlen(cmd), FTPCmd).
        ftp_cmd_lookup_add(cmd_lookup, cmd, &conf);
        ftp_cmd = Some(conf);
    }

    // ground cc:619-:625: check_validity = true; reset any prior format; attach.
    // Deviation: the Rust FtpCmdConf seat has no check_validity/param_format
    // fields; the built tree is returned through out_tree instead.
    *out_tree = Some(tree);

    FTPP_SUCCESS
}

// ---- ground cc:630-:658 — ProcessFTPAllowBounce ----

/// ground ProcessFTPAllowBounce (cc:635-:658, declared ftp_parse.h:61).
///
/// Deviation: ground reads ClientConf->bounce_lookup (cc:648); the Rust
/// FtpClientProtoConf seat has no bounce_lookup field, so the lookup handle is
/// passed in directly.
pub fn process_ftp_allow_bounce(
    bounce_lookup: &BounceLookup,
    addr: &[u8],
    low: u16,
    high: u16,
) -> i32 {
    // ground cc:640-:641: newBounce = snort_calloc(sizeof(FTP_BOUNCE_TO)).
    let mut new_bounce = FtpBounceTo::default();

    // ground cc:643: newBounce->ip.set(addr, len == 4 ? AF_INET : AF_INET6).
    // Deviation: the Rust seat carries Vec<u8>, so the SfIp is built first and
    // its bytes stored; ground's relevant_bits member is not set by this leg.
    let fam: i16 = if addr.len() == 4 { AF_INET } else { AF_INET6 };
    let mut ip = SfIp::new();
    ip.set_raw(addr, fam);
    new_bounce.ip = ip.ip8.to_vec();

    // ground cc:644-:645: portlo/porthi.
    new_bounce.portlo = low;
    new_bounce.porthi = high;

    // ground cc:647-:648: ftp_bounce_lookup_add(ClientConf->bounce_lookup, &newBounce->ip, newBounce).
    let i_ret = ftp_bounce_lookup_add(bounce_lookup, &new_bounce.ip, &new_bounce);
    if i_ret != FTPP_SUCCESS {
        // ground cc:652: ParseError("Failed to add configuration for Bounce object '%s'.", ALLOW_BOUNCE)
        // — no free-function Rust owner. ground cc:653 snort_free is RAII here.
        return FTPP_FATAL_ERR;
    }

    FTPP_SUCCESS
}