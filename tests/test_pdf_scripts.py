# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Markus Lorber and eFa-next contributors
# Author: Markus Lorber, Lukasz Galusinski
"""PDF reports in every script (6.0.0.9): the bidirectional algorithm, Arabic shaping, the font chain per script and the
fallback to '?' without a font. The tests with the real fonts run only where the font packages are installed."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')
sys.path.insert(0, os.path.join(ROOT, 'next/usr/lib/eFa/python'))
import efa_pdf  # noqa: E402

LRM, RLM, LRE, RLE, PDF, LRO, RLO = '‎', '‏', '‪', '‫', '‬', '‭', '‮'
LRI, RLI, FSI, PDI = '⁦', '⁧', '⁨', '⁩'
SHALOM, OLAM = 'שלום', 'עולם'


def text_of(pdf):
    return b''.join(stream for stream in efa_pdf.page_streams(pdf) if b' Tf ' in stream)  # the page contents


def font(name):
    return efa_pdf._font(name)


class Bidi(unittest.TestCase):
    def test_left_to_right_unchanged(self):
        self.assertEqual(efa_pdf.visual('plain text (1)'), 'plain text (1)')
        self.assertEqual(efa_pdf.visual('a' + LRM + 'b'), 'ab', 'a mark is not drawn')

    def test_hebrew_paragraph_with_numbers(self):
        self.assertEqual(efa_pdf.visual(f'{SHALOM} 123 {OLAM}'), f'{OLAM[::-1]} 123 {SHALOM[::-1]}')
        self.assertEqual(efa_pdf.visual(f'{SHALOM} 10-20'), f'10-20 {SHALOM[::-1]}', 'ES between numbers (W4)')
        self.assertEqual(efa_pdf.visual(f'{SHALOM} $100'), f'$100 {SHALOM[::-1]}', 'ET next to a number (W5)')
        self.assertEqual(efa_pdf.visual(f'{SHALOM} 1,5'), f'1,5 {SHALOM[::-1]}', 'CS between numbers (W4)')

    def test_brackets_mirrored(self):
        self.assertEqual(efa_pdf.visual(f'{SHALOM} ({OLAM})'), f'({OLAM[::-1]}) {SHALOM[::-1]}')
        self.assertEqual(efa_pdf.visual(f'{SHALOM} [1]'), f'[1] {SHALOM[::-1]}')
        # N0: the pair takes the direction of the Hebrew word before it in a left-to-right line.
        self.assertEqual(efa_pdf.visual(f'Total: {SHALOM} (2)'), f'Total: (2) {SHALOM[::-1]}')

    def test_mixed_sentences(self):
        self.assertEqual(efa_pdf.visual(f'The word {SHALOM} means peace'), f'The word {SHALOM[::-1]} means peace')
        self.assertEqual(efa_pdf.visual(f'{SHALOM} world {OLAM}'), f'{OLAM[::-1]} world {SHALOM[::-1]}')
        self.assertEqual(efa_pdf.visual('abc def', 1), 'abc def', 'Latin in a right-to-left paragraph keeps its order')

    def test_explicit_marks(self):
        self.assertEqual(efa_pdf.visual(f'{SHALOM}!', 0), f'{SHALOM[::-1]}!')
        self.assertEqual(efa_pdf.visual(f'{SHALOM}!{RLM}', 0), f'!{SHALOM[::-1]}', 'RLM makes the ! right to left')
        self.assertEqual(efa_pdf.visual('abc!', 1), '!abc')
        self.assertEqual(efa_pdf.visual(f'abc!{LRM}', 1), 'abc!', 'LRM keeps the ! with abc')

    def test_overrides_and_embeddings(self):
        self.assertEqual(efa_pdf.visual(f'x {RLO}abc{PDF} y'), 'x cba y')
        self.assertEqual(efa_pdf.visual(f'{LRO}{SHALOM}{PDF}'), SHALOM, 'LRO keeps the logical order')
        self.assertEqual([efa_pdf.levels(f'a{RLE}b{PDF}c')[i] for i in (0, 2, 4)], [0, 2, 0], 'the controls themselves have no level')
        self.assertEqual(efa_pdf.levels(f'a{RLE}{LRE}b{PDF}{PDF}')[3], 2)
        self.assertEqual(efa_pdf.levels(f'a{RLE}{SHALOM[0]}{PDF}')[2], 1)

    def test_isolates(self):
        # P2 skips an isolate: the paragraph is left to right because of abc.
        self.assertEqual(efa_pdf.direction(f'{RLI}{SHALOM}{PDI} abc'), 0)
        self.assertEqual(efa_pdf.visual(f'{RLI}{SHALOM}{PDI} abc'), f'{SHALOM[::-1]} abc')
        self.assertEqual(efa_pdf.visual(f'{SHALOM} abc'), f'abc {SHALOM[::-1]}')
        # FSI takes the direction of its first strong letter.
        self.assertEqual(efa_pdf.visual(f'x {FSI}{SHALOM} abc{PDI} y'), f'x abc {SHALOM[::-1]} y')
        self.assertEqual(efa_pdf.levels(f'a{LRI}b{PDI}c'), [0, 0, 2, 0, 0], 'isolate initiator and PDI on the outer level')

    def test_arabic_with_digits_and_harakat(self):
        word = 'عدد'  # 'adad
        shaped = efa_pdf.shape(word)
        self.assertEqual(efa_pdf.visual(f'{word} 123'), f'123 {shaped[::-1]}', 'European digits after Arabic (W2: AN)')
        self.assertEqual(efa_pdf.visual(f'{word} ١٢٣'), f'١٢٣ {shaped[::-1]}', 'Arabic-Indic digits')
        self.assertEqual(efa_pdf.visual(f'{word} 1,000'), f'1,000 {shaped[::-1]}')
        # A haraka stays after its letter (L3), so it is drawn over it.
        self.assertEqual(efa_pdf.visual('بَب'), 'ﺐﺑَ')


class Shaping(unittest.TestCase):
    def test_forms(self):
        self.assertEqual(efa_pdf.shape('ببب'), 'ﺑﺒﺐ')
        self.assertEqual(efa_pdf.shape('اب'), 'ﺍﺏ', 'alef does not join the next letter')
        self.assertEqual(efa_pdf.shape('م'), 'ﻡ', 'isolated meem')

    def test_harakat_do_not_break_joining(self):
        self.assertEqual(efa_pdf.shape('بَبَ'), 'ﺑَﺐَ')
        self.assertEqual(efa_pdf.shape('بَّب'), 'ﺑَّﺐ', 'shadda with fatha')

    def test_lam_alef(self):
        self.assertEqual(efa_pdf.shape('لا'), 'ﻻ')
        self.assertEqual(efa_pdf.shape('بلا'), 'ﺑﻼ', 'joined to the letter before')
        self.assertEqual(efa_pdf.shape('لأ'), 'ﻷ', 'with hamza above')
        self.assertEqual(efa_pdf.shape('لَا'), 'ﻻَ', 'a haraka between lam and alef')

    def test_joiners(self):
        self.assertEqual(efa_pdf.shape('ب‌ب'), 'ﺏ‌ﺏ', 'ZWNJ breaks the joining')
        self.assertEqual(efa_pdf.shape('بـ'), 'ﺑـ', 'tatweel joins')
        self.assertEqual(efa_pdf.shape('ب‍'), 'ﺑ‍', 'ZWJ joins')

    def test_not_arabic(self):
        self.assertEqual(efa_pdf.shape(SHALOM), SHALOM)


class FontChain(unittest.TestCase):
    """Fake font paths: a missing font falls back along the chain, and a letter no font has becomes '?'."""

    def setUp(self):
        efa_pdf._font.cache_clear()
        self.addCleanup(efa_pdf._font.cache_clear)

    def missing(self, *names):
        patch = mock.patch.dict(efa_pdf.FONT_FILES, {name: ('/nonexistent/' + name.decode() + '.ttf',) for name in names})
        patch.start()
        self.addCleanup(patch.stop)
        efa_pdf._font.cache_clear()

    def test_no_font_at_all(self):
        self.missing(*efa_pdf.FONT_FILES)
        pdf = efa_pdf.report('x', [('p', f'{SHALOM} 中文 مرحبا')])
        self.assertNotIn(b'/FontFile2', pdf)
        self.assertIn(b'(???? ?? ?????) Tj', text_of(pdf))

    def test_cff_font_refused(self):
        with tempfile.NamedTemporaryFile(suffix='.otf') as f:
            f.write(b'OTTO' + b'\0' * 64)
            f.flush()
            with mock.patch.dict(efa_pdf.FONT_FILES, {b'U4': (f.name,)}):
                efa_pdf._font.cache_clear()
                self.assertIsNone(efa_pdf._font(b'U4'), 'only TrueType outlines are embedded')

    @unittest.skipUnless(font(b'U1'), 'dejavu-sans-fonts not installed')
    def test_without_noto_arabic_and_hebrew_from_dejavu(self):
        self.missing(b'U4', b'U5', b'U6', b'U7')
        text = text_of(efa_pdf.report('x', [('p', 'مرحبا'), ('p', SHALOM)]))
        self.assertNotIn(b'/U4', text)
        self.assertNotIn(b'/U6', text)
        self.assertIn(b'%04x' % font(b'U1')['cmap'][0xfee3], text, 'meem initial from DejaVu')
        self.assertIn(b'%04x' % font(b'U1')['cmap'][ord(SHALOM[0])], text)

    @unittest.skipUnless(font(b'U1'), 'dejavu-sans-fonts not installed')
    def test_without_droid_cjk_becomes_question_mark(self):
        self.missing(b'U3')
        pdf = efa_pdf.report('x', [('p', '中文')])
        mark = b'%04x' % font(b'U1')['cmap'][ord('?')]
        self.assertIn(b'/U1 10 Tf <' + mark * 2 + b'> Tj', text_of(pdf))
        self.assertNotIn(b'/U3', pdf)


def check(case, pdf, *words):
    """qpdf finds no error; pdftotext (where installed) reads the words."""
    with tempfile.NamedTemporaryFile(suffix='.pdf') as f:
        f.write(pdf)
        f.flush()
        if shutil.which('qpdf'):
            done = subprocess.run(['qpdf', '--check', f.name], capture_output=True)
            case.assertEqual(done.returncode, 0, done.stdout[-300:])
        if words and shutil.which('pdftotext'):
            out = subprocess.run(['pdftotext', f.name, '-'], capture_output=True).stdout.decode()
            for word in words:
                case.assertIn(word, out)


class Robust(unittest.TestCase):
    """Review 6.0.0.9: a damaged font file and many scripts in one report."""

    def test_damaged_glyph_has_no_centre(self):
        damaged = {'data': bytes(8), 'loca': 0, 'long_loca': False, 'glyf': 4}
        self.assertEqual(efa_pdf._center(damaged, 500), 0, 'a glyph past the file')

    def test_forms_cache_keeps_arabic_only(self):
        efa_pdf._FORMS.clear()
        for char in 'abc漢字שלום':
            self.assertEqual(efa_pdf._forms(char), (None, None, None, None))
        self.assertEqual(efa_pdf._FORMS, {})
        efa_pdf._forms('ب')
        self.assertEqual(list(efa_pdf._FORMS), ['ب'])

    def test_fonts_stay_loaded(self):
        self.assertIsNone(efa_pdf._font.cache_info().maxsize, 'every font of the chains read once')


class RealFonts(unittest.TestCase):
    """The installed fonts: the right one is embedded for each script."""

    def setUp(self):
        efa_pdf._font.cache_clear()

    @unittest.skipUnless(font(b'U1') and font(b'U3'), 'dejavu-sans-fonts or google-droid-sans-fonts not installed')
    def test_chinese_and_japanese(self):
        pdf = efa_pdf.report('报告', [('p', '中文测试'), ('p', '日本語のテスト カタカナ ひらがな')])
        text = text_of(pdf)
        cmap = font(b'U3')['cmap']
        for char in '中文日本語のテカひ':
            self.assertIn(b'%04x' % cmap[ord(char)], text, char)
        self.assertIn(b'/U3 10 Tf <', text)
        self.assertIn(b'/U3 9 Tf <', text, 'bold title from the fallback too')
        check(self, pdf, '中文测试', '日本語のテスト')

    @unittest.skipUnless(font(b'U1') and font(b'U4') and font(b'U5'), 'google-noto-sans-arabic-fonts not installed')
    def test_arabic(self):
        arabic = 'مَرحبا بالسلام 2026'
        pdf = efa_pdf.report('x', [('h', 'تقرير'), ('p', arabic)])
        text = text_of(pdf)
        cmap = font(b'U4')['cmap']
        self.assertIn(b'/U4 10 Tf [', text, 'Noto Sans Arabic with a positioned haraka')
        self.assertIn(b'/U5 13 Tf <', text, 'the heading in Noto Sans Arabic Bold')
        for char in 'ﻣﻼَ':  # meem initial, lam-alef final, fatha
            self.assertIn(b'%04x' % cmap[ord(char)], text, hex(ord(char)))
        self.assertIn(b'/U1 10 Tf <', text, 'the digits from DejaVu Sans')
        visual = efa_pdf.visual(arabic)
        self.assertTrue(visual.startswith('2026 '), visual)
        check(self, pdf)

    @unittest.skipUnless(font(b'U1') and font(b'U6'), 'google-noto-sans-hebrew-fonts not installed')
    def test_hebrew(self):
        pdf = efa_pdf.report('x', [('p', f'{SHALOM} (12) {OLAM}'), ('table', [('A', 200), ('B', 200)], [(SHALOM, 'ok')])])
        text = text_of(pdf)
        self.assertIn(b'/U6 10 Tf <' + b''.join(b'%04x' % font(b'U6')['cmap'][ord(c)] for c in OLAM[::-1]) + b'>', text)
        self.assertIn(b'/U6 9 Tf <', text, 'a table cell')
        check(self, pdf)

    @unittest.skipUnless(font(b'U1') and font(b'U6'), 'google-noto-sans-hebrew-fonts not installed')
    def test_hebrew_point_over_its_letter(self):
        text = text_of(efa_pdf.report('x', [('p', 'שָ')]))  # shin with qamats
        shift = round((font(b'U6')['widths'][font(b'U6')['cmap'][0x05e9]] / 2 + efa_pdf._center(font(b'U6'), font(b'U6')['cmap'][0x05b8]))
                      * 1000.0 / font(b'U6')['units'])
        self.assertIn(b'<%04x> %d <%04x> %d] TJ' % (font(b'U6')['cmap'][0x05e9], shift, font(b'U6')['cmap'][0x05b8], -shift), text)

    @unittest.skipUnless(font(b'U1'), 'dejavu-sans-fonts not installed')
    def test_build_keeps_the_line_direction(self):
        # A wrapped right-to-left line: its second part, which starts with Latin, stays in a right-to-left paragraph.
        with mock.patch.object(efa_pdf, 'visual', wraps=efa_pdf.visual) as seen:
            pdf = efa_pdf.build([SHALOM + ' ' + 'x ' * 50 + OLAM])
        self.assertEqual([call.args[1] for call in seen.call_args_list], [1, 1])
        check(self, pdf)


if __name__ == '__main__':
    unittest.main()
