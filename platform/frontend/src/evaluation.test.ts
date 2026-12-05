import {it,expect} from 'vitest';
import {speechScore} from './evaluation';
it('считает замены, пропуски и вставки; пустой ответ не идеален',()=>{
 expect(speechScore('один два три','один четыре').word_errors).toBe(2);
 expect(speechScore('код','код код код').wer).toBe(2);
 expect(speechScore('код','').wer).toBe(1);
});
it('сохраняет казахские буквы, нормализует пунктуацию и ограничивает объём',()=>{
 expect(speechScore('ҚҰПИЯ код!','құпия, код').wer).toBe(0);
 expect(speechScore('қ','к').cer).toBe(1);
 expect(()=>speechScore('!!!','код')).toThrow('empty');
 expect(()=>speechScore('код','а'.repeat(2001))).toThrow('limit');
});
