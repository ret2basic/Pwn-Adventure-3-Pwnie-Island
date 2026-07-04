#!/usr/bin/env python3
"""Standalone Python evaluator for the native Blocky FinalStage circuit."""
import json
NODES = json.loads('[{"op": "const", "value": false}, {"op": "const", "value": true}, {"op": "unknown"}, {"index": 0, "name": "i0", "op": "input"}, {"index": 1, "name": "i1", "op": "input"}, {"index": 2, "name": "i2", "op": "input"}, {"index": 3, "name": "i3", "op": "input"}, {"index": 4, "name": "i4", "op": "input"}, {"index": 5, "name": "i5", "op": "input"}, {"index": 6, "name": "i6", "op": "input"}, {"index": 7, "name": "i7", "op": "input"}, {"index": 8, "name": "i8", "op": "input"}, {"index": 9, "name": "i9", "op": "input"}, {"index": 10, "name": "i10", "op": "input"}, {"index": 11, "name": "i11", "op": "input"}, {"index": 12, "name": "i12", "op": "input"}, {"index": 13, "name": "i13", "op": "input"}, {"index": 14, "name": "i14", "op": "input"}, {"index": 15, "name": "i15", "op": "input"}, {"index": 16, "name": "i16", "op": "input"}, {"index": 17, "name": "i17", "op": "input"}, {"index": 18, "name": "i18", "op": "input"}, {"index": 19, "name": "i19", "op": "input"}, {"index": 20, "name": "i20", "op": "input"}, {"index": 21, "name": "i21", "op": "input"}, {"index": 22, "name": "i22", "op": "input"}, {"index": 23, "name": "i23", "op": "input"}, {"index": 24, "name": "i24", "op": "input"}, {"index": 25, "name": "i25", "op": "input"}, {"index": 26, "name": "i26", "op": "input"}, {"index": 27, "name": "i27", "op": "input"}, {"index": 28, "name": "i28", "op": "input"}, {"index": 29, "name": "i29", "op": "input"}, {"index": 30, "name": "i30", "op": "input"}, {"index": 31, "name": "i31", "op": "input"}, {"arg": 24, "op": "not"}, {"arg": 5, "op": "not"}, {"args": [5, 35], "op": "xor"}, {"arg": 37, "op": "not"}, {"arg": 4, "op": "not"}, {"arg": 23, "op": "not"}, {"args": [23, 40], "op": "and"}, {"args": [40, 41], "op": "or"}, {"args": [4, 23], "op": "and"}, {"args": [4, 42], "op": "and"}, {"args": [39, 44], "op": "or"}, {"arg": 22, "op": "not"}, {"arg": 3, "op": "not"}, {"args": [22, 46], "op": "and"}, {"args": [22, 48], "op": "or"}, {"args": [3, 46], "op": "and"}, {"args": [3, 49], "op": "and"}, {"args": [47, 51], "op": "or"}, {"arg": 18, "op": "not"}, {"arg": 21, "op": "not"}, {"args": [21, 54], "op": "and"}, {"args": [54, 55], "op": "or"}, {"args": [18, 21], "op": "and"}, {"args": [18, 56], "op": "and"}, {"args": [53, 58], "op": "or"}, {"arg": 17, "op": "not"}, {"arg": 20, "op": "not"}, {"args": [20, 61], "op": "and"}, {"args": [20, 62], "op": "or"}, {"args": [60, 61], "op": "and"}, {"args": [60, 63], "op": "and"}, {"args": [17, 65], "op": "or"}, {"arg": 16, "op": "not"}, {"arg": 19, "op": "not"}, {"args": [19, 68], "op": "and"}, {"args": [19, 69], "op": "or"}, {"args": [67, 68], "op": "and"}, {"args": [67, 70], "op": "and"}, {"args": [16, 72], "op": "or"}, {"arg": 34, "op": "not"}, {"arg": 15, "op": "not"}, {"args": [34, 74], "op": "and"}, {"args": [34, 76], "op": "or"}, {"args": [15, 74], "op": "and"}, {"args": [15, 77], "op": "and"}, {"args": [75, 79], "op": "or"}, {"arg": 14, "op": "not"}, {"arg": 33, "op": "not"}, {"args": [33, 82], "op": "and"}, {"args": [33, 83], "op": "or"}, {"args": [81, 82], "op": "and"}, {"args": [81, 84], "op": "and"}, {"args": [14, 86], "op": "or"}, {"arg": 13, "op": "not"}, {"arg": 32, "op": "not"}, {"args": [32, 89], "op": "and"}, {"args": [32, 90], "op": "or"}, {"args": [88, 89], "op": "and"}, {"args": [88, 91], "op": "and"}, {"args": [13, 93], "op": "or"}, {"arg": 12, "op": "not"}, {"arg": 31, "op": "not"}, {"args": [31, 96], "op": "and"}, {"args": [31, 97], "op": "or"}, {"args": [95, 96], "op": "and"}, {"args": [95, 98], "op": "and"}, {"args": [12, 100], "op": "or"}, {"arg": 11, "op": "not"}, {"arg": 30, "op": "not"}, {"args": [30, 103], "op": "and"}, {"args": [30, 104], "op": "or"}, {"args": [102, 103], "op": "and"}, {"args": [102, 105], "op": "and"}, {"args": [11, 107], "op": "or"}, {"args": [102, 103], "op": "xor"}, {"arg": 109, "op": "not"}, {"arg": 10, "op": "not"}, {"arg": 29, "op": "not"}, {"args": [109, 110], "op": "and"}, {"args": [110, 113], "op": "or"}, {"args": [29, 109], "op": "and"}, {"args": [29, 114], "op": "and"}, {"args": [112, 116], "op": "or"}, {"args": [10, 29, 109], "op": "and"}, {"args": [10, 117], "op": "and"}, {"args": [111, 119], "op": "or"}, {"arg": 106, "op": "not"}, {"arg": 118, "op": "not"}, {"args": [10, 29, 109, 122], "op": "and"}, {"args": [122, 123], "op": "or"}, {"args": [10, 29, 109, 121], "op": "and"}, {"args": [106, 125], "op": "or"}, {"args": [102, 103, 121], "op": "and"}, {"args": [121, 124], "op": "and"}, {"args": [127, 128], "op": "or"}, {"args": [95, 96], "op": "xor"}, {"arg": 130, "op": "not"}, {"arg": 126, "op": "not"}, {"args": [130, 131], "op": "and"}, {"args": [131, 133], "op": "or"}, {"args": [126, 130], "op": "and"}, {"args": [126, 134], "op": "and"}, {"args": [132, 136], "op": "or"}, {"arg": 99, "op": "not"}, {"arg": 135, "op": "not"}, {"args": [126, 130, 139], "op": "and"}, {"args": [139, 140], "op": "or"}, {"args": [126, 130, 138], "op": "and"}, {"args": [99, 142], "op": "or"}, {"args": [95, 96, 138], "op": "and"}, {"args": [138, 141], "op": "and"}, {"args": [144, 145], "op": "or"}, {"args": [88, 89], "op": "xor"}, {"arg": 147, "op": "not"}, {"arg": 143, "op": "not"}, {"args": [147, 148], "op": "and"}, {"args": [148, 150], "op": "or"}, {"args": [143, 147], "op": "and"}, {"args": [143, 151], "op": "and"}, {"args": [149, 153], "op": "or"}, {"arg": 92, "op": "not"}, {"arg": 152, "op": "not"}, {"args": [143, 147, 156], "op": "and"}, {"args": [156, 157], "op": "or"}, {"args": [143, 147, 155], "op": "and"}, {"args": [92, 159], "op": "or"}, {"args": [88, 89, 155], "op": "and"}, {"args": [155, 158], "op": "and"}, {"args": [161, 162], "op": "or"}, {"args": [81, 82], "op": "xor"}, {"arg": 164, "op": "not"}, {"arg": 160, "op": "not"}, {"args": [164, 165], "op": "and"}, {"args": [165, 167], "op": "or"}, {"args": [160, 164], "op": "and"}, {"args": [160, 168], "op": "and"}, {"args": [166, 170], "op": "or"}, {"arg": 85, "op": "not"}, {"arg": 169, "op": "not"}, {"args": [160, 164, 173], "op": "and"}, {"args": [173, 174], "op": "or"}, {"args": [160, 164, 172], "op": "and"}, {"args": [85, 176], "op": "or"}, {"args": [81, 82, 172], "op": "and"}, {"args": [172, 175], "op": "and"}, {"args": [178, 179], "op": "or"}, {"args": [15, 74], "op": "xor"}, {"arg": 181, "op": "not"}, {"arg": 177, "op": "not"}, {"args": [181, 182], "op": "and"}, {"args": [182, 184], "op": "or"}, {"args": [177, 181], "op": "and"}, {"args": [177, 185], "op": "and"}, {"args": [183, 187], "op": "or"}, {"arg": 78, "op": "not"}, {"arg": 186, "op": "not"}, {"args": [177, 181, 190], "op": "and"}, {"args": [190, 191], "op": "or"}, {"args": [177, 181, 189], "op": "and"}, {"args": [78, 193], "op": "or"}, {"args": [15, 74, 189], "op": "and"}, {"args": [189, 192], "op": "and"}, {"args": [195, 196], "op": "or"}, {"args": [67, 68], "op": "xor"}, {"arg": 198, "op": "not"}, {"arg": 194, "op": "not"}, {"args": [198, 199], "op": "and"}, {"args": [199, 201], "op": "or"}, {"args": [194, 198], "op": "and"}, {"args": [194, 202], "op": "and"}, {"args": [200, 204], "op": "or"}, {"arg": 71, "op": "not"}, {"arg": 203, "op": "not"}, {"args": [194, 198, 207], "op": "and"}, {"args": [207, 208], "op": "or"}, {"args": [194, 198, 206], "op": "and"}, {"args": [71, 210], "op": "or"}, {"args": [67, 68, 206], "op": "and"}, {"args": [206, 209], "op": "and"}, {"args": [212, 213], "op": "or"}, {"args": [60, 61], "op": "xor"}, {"arg": 215, "op": "not"}, {"arg": 211, "op": "not"}, {"args": [215, 216], "op": "and"}, {"args": [216, 218], "op": "or"}, {"args": [211, 215], "op": "and"}, {"args": [211, 219], "op": "and"}, {"args": [217, 221], "op": "or"}, {"arg": 64, "op": "not"}, {"arg": 220, "op": "not"}, {"args": [211, 215, 224], "op": "and"}, {"args": [224, 225], "op": "or"}, {"args": [211, 215, 223], "op": "and"}, {"args": [64, 227], "op": "or"}, {"args": [60, 61, 223], "op": "and"}, {"args": [223, 226], "op": "and"}, {"args": [229, 230], "op": "or"}, {"args": [18, 21], "op": "xor"}, {"arg": 232, "op": "not"}, {"arg": 228, "op": "not"}, {"args": [232, 233], "op": "and"}, {"args": [233, 235], "op": "or"}, {"args": [228, 232], "op": "and"}, {"args": [228, 236], "op": "and"}, {"args": [234, 238], "op": "or"}, {"arg": 57, "op": "not"}, {"arg": 237, "op": "not"}, {"args": [228, 232, 241], "op": "and"}, {"args": [241, 242], "op": "or"}, {"args": [228, 232, 240], "op": "and"}, {"args": [57, 244], "op": "or"}, {"args": [18, 21, 240], "op": "and"}, {"args": [240, 243], "op": "and"}, {"args": [246, 247], "op": "or"}, {"args": [3, 46], "op": "xor"}, {"arg": 249, "op": "not"}, {"arg": 245, "op": "not"}, {"args": [249, 250], "op": "and"}, {"args": [250, 252], "op": "or"}, {"args": [245, 249], "op": "and"}, {"args": [245, 253], "op": "and"}, {"args": [251, 255], "op": "or"}, {"arg": 50, "op": "not"}, {"arg": 254, "op": "not"}, {"args": [245, 249, 258], "op": "and"}, {"args": [258, 259], "op": "or"}, {"args": [245, 249, 257], "op": "and"}, {"args": [50, 261], "op": "or"}, {"args": [3, 46, 257], "op": "and"}, {"args": [257, 260], "op": "and"}, {"args": [263, 264], "op": "or"}, {"args": [4, 23], "op": "xor"}, {"arg": 266, "op": "not"}, {"arg": 262, "op": "not"}, {"args": [266, 267], "op": "and"}, {"args": [267, 269], "op": "or"}, {"args": [262, 266], "op": "and"}, {"args": [262, 270], "op": "and"}, {"args": [268, 272], "op": "or"}, {"arg": 43, "op": "not"}, {"arg": 271, "op": "not"}, {"args": [262, 266, 275], "op": "and"}, {"args": [275, 276], "op": "or"}, {"args": [262, 266, 274], "op": "and"}, {"args": [43, 278], "op": "or"}, {"args": [4, 23, 274], "op": "and"}, {"args": [274, 277], "op": "and"}, {"args": [280, 281], "op": "or"}, {"arg": 279, "op": "not"}, {"args": [37, 279], "op": "xor"}, {"arg": 284, "op": "not"}, {"arg": 25, "op": "not"}, {"arg": 6, "op": "not"}, {"args": [6, 25], "op": "xor"}, {"arg": 288, "op": "not"}, {"args": [24, 35], "op": "and"}, {"args": [24, 290], "op": "or"}, {"args": [5, 35], "op": "and"}, {"args": [5, 291], "op": "and"}, {"args": [36, 293], "op": "or"}, {"args": [37, 38], "op": "and"}, {"args": [38, 295], "op": "or"}, {"args": [37, 279], "op": "and"}, {"args": [279, 296], "op": "and"}, {"args": [283, 298], "op": "or"}, {"arg": 292, "op": "not"}, {"arg": 297, "op": "not"}, {"args": [37, 279, 301], "op": "and"}, {"args": [301, 302], "op": "or"}, {"args": [37, 279, 300], "op": "and"}, {"args": [292, 304], "op": "or"}, {"args": [5, 35, 300], "op": "and"}, {"args": [300, 303], "op": "and"}, {"args": [306, 307], "op": "or"}, {"arg": 305, "op": "not"}, {"args": [288, 305], "op": "xor"}, {"arg": 310, "op": "not"}, {"args": [4, 39], "op": "and"}, {"args": [4, 312], "op": "or"}, {"args": [39, 310], "op": "and"}, {"args": [311, 314], "op": "or"}, {"args": [310, 311], "op": "and"}, {"args": [310, 313], "op": "and"}, {"args": [316, 317], "op": "or"}, {"arg": 315, "op": "not"}, {"args": [315, 319], "op": "and"}, {"args": [319, 320], "op": "or"}, {"args": [20, 315], "op": "and"}, {"args": [61, 322], "op": "or"}, {"args": [20, 321], "op": "and"}, {"args": [62, 324], "op": "or"}, {"args": [284, 323], "op": "and"}, {"args": [285, 326], "op": "or"}, {"args": [284, 285], "op": "and"}, {"args": [284, 325], "op": "and"}, {"args": [328, 329], "op": "or"}, {"arg": 7, "op": "not"}, {"arg": 26, "op": "not"}, {"args": [7, 26], "op": "xor"}, {"arg": 333, "op": "not"}, {"args": [25, 286], "op": "and"}, {"args": [286, 335], "op": "or"}, {"args": [6, 25], "op": "and"}, {"args": [6, 336], "op": "and"}, {"args": [287, 338], "op": "or"}, {"args": [288, 289], "op": "and"}, {"args": [289, 340], "op": "or"}, {"args": [288, 305], "op": "and"}, {"args": [305, 341], "op": "and"}, {"args": [309, 343], "op": "or"}, {"arg": 337, "op": "not"}, {"arg": 342, "op": "not"}, {"args": [288, 305, 346], "op": "and"}, {"args": [346, 347], "op": "or"}, {"args": [288, 305, 345], "op": "and"}, {"args": [337, 349], "op": "or"}, {"args": [6, 25, 345], "op": "and"}, {"args": [345, 348], "op": "and"}, {"args": [351, 352], "op": "or"}, {"arg": 350, "op": "not"}, {"args": [333, 350], "op": "xor"}, {"arg": 355, "op": "not"}, {"args": [46, 356], "op": "and"}, {"args": [355, 357], "op": "or"}, {"args": [355, 356], "op": "and"}, {"args": [49, 356], "op": "and"}, {"args": [359, 360], "op": "or"}, {"arg": 8, "op": "not"}, {"arg": 27, "op": "not"}, {"args": [362, 363], "op": "xor"}, {"arg": 364, "op": "not"}, {"args": [26, 332], "op": "and"}, {"args": [332, 366], "op": "or"}, {"args": [7, 26], "op": "and"}, {"args": [7, 367], "op": "and"}, {"args": [331, 369], "op": "or"}, {"args": [333, 334], "op": "and"}, {"args": [334, 371], "op": "or"}, {"args": [333, 350], "op": "and"}, {"args": [350, 372], "op": "and"}, {"args": [354, 374], "op": "or"}, {"arg": 368, "op": "not"}, {"arg": 373, "op": "not"}, {"args": [333, 350, 377], "op": "and"}, {"args": [377, 378], "op": "or"}, {"args": [333, 350, 376], "op": "and"}, {"args": [368, 380], "op": "or"}, {"args": [7, 26, 376], "op": "and"}, {"args": [376, 379], "op": "and"}, {"args": [382, 383], "op": "or"}, {"arg": 381, "op": "not"}, {"args": [364, 381], "op": "xor"}, {"arg": 386, "op": "not"}, {"args": [6, 287], "op": "and"}, {"args": [6, 388], "op": "or"}, {"args": [287, 386], "op": "and"}, {"args": [387, 390], "op": "or"}, {"args": [386, 387], "op": "and"}, {"args": [386, 389], "op": "and"}, {"args": [392, 393], "op": "or"}, {"arg": 327, "op": "not"}, {"arg": 358, "op": "not"}, {"arg": 391, "op": "not"}, {"args": [391, 397], "op": "and"}, {"args": [397, 398], "op": "or"}, {"args": [391, 396], "op": "and"}, {"args": [355, 357, 400], "op": "or"}, {"args": [358, 396], "op": "and"}, {"args": [396, 399], "op": "and"}, {"args": [402, 403], "op": "or"}, {"args": [395, 401], "op": "and"}, {"args": [285, 326, 405], "op": "or"}, {"args": [327, 395], "op": "and"}, {"args": [395, 404], "op": "and"}, {"args": [407, 408], "op": "or"}, {"arg": 9, "op": "not"}, {"arg": 28, "op": "not"}, {"args": [410, 411], "op": "xor"}, {"arg": 412, "op": "not"}, {"args": [27, 363], "op": "and"}, {"args": [27, 414], "op": "or"}, {"args": [362, 363], "op": "and"}, {"args": [362, 415], "op": "and"}, {"args": [8, 417], "op": "or"}, {"args": [364, 365], "op": "and"}, {"args": [365, 419], "op": "or"}, {"args": [364, 381], "op": "and"}, {"args": [381, 420], "op": "and"}, {"args": [385, 422], "op": "or"}, {"arg": 416, "op": "not"}, {"arg": 421, "op": "not"}, {"args": [364, 381, 425], "op": "and"}, {"args": [425, 426], "op": "or"}, {"args": [364, 381, 424], "op": "and"}, {"args": [416, 428], "op": "or"}, {"args": [362, 363, 424], "op": "and"}, {"args": [424, 427], "op": "and"}, {"args": [430, 431], "op": "or"}, {"arg": 429, "op": "not"}, {"args": [412, 429], "op": "xor"}, {"arg": 434, "op": "not"}, {"args": [24, 435], "op": "xor"}, {"arg": 436, "op": "not"}, {"args": [436, 437], "op": "and"}, {"args": [437, 438], "op": "or"}, {"args": [434, 436], "op": "and"}, {"args": [435, 440], "op": "or"}, {"args": [434, 435], "op": "and"}, {"args": [434, 439], "op": "and"}, {"args": [442, 443], "op": "or"}, {"args": [10, 29], "op": "xor"}, {"arg": 445, "op": "not"}, {"args": [8, 362], "op": "and"}, {"args": [8, 447], "op": "or"}, {"args": [362, 445], "op": "and"}, {"args": [446, 449], "op": "or"}, {"args": [445, 446], "op": "and"}, {"args": [445, 448], "op": "and"}, {"args": [451, 452], "op": "or"}, {"arg": 406, "op": "not"}, {"arg": 441, "op": "not"}, {"arg": 450, "op": "not"}, {"args": [450, 456], "op": "and"}, {"args": [456, 457], "op": "or"}, {"args": [450, 455], "op": "and"}, {"args": [435, 440, 459], "op": "or"}, {"args": [441, 455], "op": "and"}, {"args": [455, 458], "op": "and"}, {"args": [461, 462], "op": "or"}, {"args": [454, 460], "op": "and"}, {"args": [285, 326, 405, 464], "op": "or"}, {"args": [406, 454], "op": "and"}, {"args": [454, 463], "op": "and"}, {"args": [466, 467], "op": "or"}, {"args": [29, 112], "op": "and"}, {"args": [112, 469], "op": "or"}, {"args": [10, 29], "op": "and"}, {"args": [10, 470], "op": "and"}, {"args": [111, 472], "op": "or"}, {"arg": 471, "op": "not"}, {"args": [109, 471], "op": "xor"}, {"arg": 475, "op": "not"}, {"args": [26, 366], "op": "or"}, {"args": [332, 476], "op": "and"}, {"args": [475, 478], "op": "or"}, {"args": [475, 476], "op": "and"}, {"args": [476, 477], "op": "and"}, {"args": [480, 481], "op": "or"}, {"args": [126, 130], "op": "xor"}, {"arg": 483, "op": "not"}, {"args": [10, 111], "op": "and"}, {"args": [10, 485], "op": "or"}, {"args": [111, 483], "op": "and"}, {"args": [484, 487], "op": "or"}, {"args": [483, 484], "op": "and"}, {"args": [483, 486], "op": "and"}, {"args": [489, 490], "op": "or"}, {"arg": 465, "op": "not"}, {"arg": 479, "op": "not"}, {"arg": 488, "op": "not"}, {"args": [488, 494], "op": "and"}, {"args": [494, 495], "op": "or"}, {"args": [488, 493], "op": "and"}, {"args": [475, 478, 497], "op": "or"}, {"args": [479, 493], "op": "and"}, {"args": [493, 496], "op": "and"}, {"args": [499, 500], "op": "or"}, {"args": [492, 498], "op": "and"}, {"args": [285, 326, 405, 464, 502], "op": "or"}, {"args": [465, 492], "op": "and"}, {"args": [492, 501], "op": "and"}, {"args": [504, 505], "op": "or"}, {"args": [143, 147], "op": "xor"}, {"arg": 507, "op": "not"}, {"args": [28, 508], "op": "xor"}, {"arg": 509, "op": "not"}, {"args": [509, 510], "op": "and"}, {"args": [510, 511], "op": "or"}, {"args": [507, 509], "op": "and"}, {"args": [508, 513], "op": "or"}, {"args": [507, 508], "op": "and"}, {"args": [507, 512], "op": "and"}, {"args": [515, 516], "op": "or"}, {"args": [160, 164], "op": "xor"}, {"arg": 518, "op": "not"}, {"args": [12, 95], "op": "and"}, {"args": [12, 520], "op": "or"}, {"args": [95, 519], "op": "and"}, {"args": [518, 522], "op": "or"}, {"args": [518, 519], "op": "and"}, {"args": [519, 521], "op": "and"}, {"args": [524, 525], "op": "or"}, {"arg": 503, "op": "not"}, {"arg": 514, "op": "not"}, {"arg": 523, "op": "not"}, {"args": [523, 529], "op": "and"}, {"args": [529, 530], "op": "or"}, {"args": [523, 528], "op": "and"}, {"args": [508, 513, 532], "op": "or"}, {"args": [514, 528], "op": "and"}, {"args": [528, 531], "op": "and"}, {"args": [534, 535], "op": "or"}, {"args": [527, 533], "op": "and"}, {"args": [285, 326, 405, 464, 502, 537], "op": "or"}, {"args": [503, 527], "op": "and"}, {"args": [527, 536], "op": "and"}, {"args": [539, 540], "op": "or"}, {"args": [177, 181], "op": "xor"}, {"arg": 542, "op": "not"}, {"args": [103, 542], "op": "and"}, {"args": [543, 544], "op": "or"}, {"args": [542, 543], "op": "and"}, {"args": [105, 542], "op": "and"}, {"args": [546, 547], "op": "or"}, {"args": [194, 198], "op": "xor"}, {"arg": 549, "op": "not"}, {"args": [14, 81], "op": "and"}, {"args": [14, 551], "op": "or"}, {"args": [81, 550], "op": "and"}, {"args": [549, 553], "op": "or"}, {"args": [549, 550], "op": "and"}, {"args": [550, 552], "op": "and"}, {"args": [555, 556], "op": "or"}, {"arg": 538, "op": "not"}, {"arg": 545, "op": "not"}, {"arg": 554, "op": "not"}, {"args": [554, 560], "op": "and"}, {"args": [560, 561], "op": "or"}, {"args": [554, 559], "op": "and"}, {"args": [543, 544, 563], "op": "or"}, {"args": [545, 559], "op": "and"}, {"args": [559, 562], "op": "and"}, {"args": [565, 566], "op": "or"}, {"args": [558, 564], "op": "and"}, {"args": [285, 326, 405, 464, 502, 537, 568], "op": "or"}, {"args": [538, 558], "op": "and"}, {"args": [558, 567], "op": "and"}, {"args": [570, 571], "op": "or"}, {"args": [211, 215], "op": "xor"}, {"arg": 573, "op": "not"}, {"args": [89, 573], "op": "and"}, {"args": [574, 575], "op": "or"}, {"args": [573, 574], "op": "and"}, {"args": [91, 573], "op": "and"}, {"args": [577, 578], "op": "or"}, {"args": [228, 232], "op": "xor"}, {"arg": 580, "op": "not"}, {"args": [16, 67], "op": "and"}, {"args": [16, 582], "op": "or"}, {"args": [67, 581], "op": "and"}, {"args": [580, 584], "op": "or"}, {"args": [580, 581], "op": "and"}, {"args": [581, 583], "op": "and"}, {"args": [586, 587], "op": "or"}, {"arg": 569, "op": "not"}, {"arg": 576, "op": "not"}, {"arg": 585, "op": "not"}, {"args": [585, 591], "op": "and"}, {"args": [591, 592], "op": "or"}, {"args": [585, 590], "op": "and"}, {"args": [574, 575, 594], "op": "or"}, {"args": [576, 590], "op": "and"}, {"args": [590, 593], "op": "and"}, {"args": [596, 597], "op": "or"}, {"args": [589, 595], "op": "and"}, {"args": [285, 326, 405, 464, 502, 537, 568, 599], "op": "or"}, {"args": [569, 589], "op": "and"}, {"args": [589, 598], "op": "and"}, {"args": [601, 602], "op": "or"}, {"args": [245, 249], "op": "xor"}, {"arg": 604, "op": "not"}, {"args": [34, 605], "op": "xor"}, {"arg": 606, "op": "not"}, {"args": [606, 607], "op": "and"}, {"args": [607, 608], "op": "or"}, {"args": [604, 606], "op": "and"}, {"args": [605, 610], "op": "or"}, {"args": [604, 605], "op": "and"}, {"args": [604, 609], "op": "and"}, {"args": [612, 613], "op": "or"}, {"args": [262, 266], "op": "xor"}, {"arg": 615, "op": "not"}, {"args": [18, 53], "op": "and"}, {"args": [18, 617], "op": "or"}, {"args": [53, 615], "op": "and"}, {"args": [616, 619], "op": "or"}, {"args": [615, 616], "op": "and"}, {"args": [615, 618], "op": "and"}, {"args": [621, 622], "op": "or"}, {"arg": 600, "op": "not"}, {"arg": 611, "op": "not"}, {"arg": 620, "op": "not"}, {"args": [625, 626], "op": "and"}, {"args": [620, 625], "op": "and"}, {"args": [605, 610, 628], "op": "or"}, {"args": [624, 625, 626], "op": "and"}, {"args": [624, 629], "op": "and"}, {"args": [285, 326, 405, 464, 502, 537, 568, 599, 631], "op": "or"}]')
OUTPUTS = [
    630,
    630,
    632,
    600,
    569,
    538,
    503,
    465,
    406,
    327,
    285,
    284,
    37,
    5,
    35,
    24,
    279,
    43,
    4,
    23,
    271,
    262,
    50,
    3,
    46,
    22,
    254,
    245,
    57,
    18,
    21,
    237,
    228,
    64,
    60,
    17,
    61,
    20,
    220,
    211,
    71,
    67,
    16,
    68,
    19,
    203,
    194,
    78,
    15,
    74,
    34,
    186,
    177,
    85,
    81,
    14,
    82,
    33,
    169,
    160,
    92,
    88,
    13,
    89,
    32,
    152,
    143,
    99,
    95,
    12,
    96,
    31,
    135,
    126,
    106,
    102,
    11,
    103,
    30,
    118,
    10,
    29,
    109,
    130,
    147,
    164,
    181,
    198,
    215,
    232,
    249,
    266,
    61,
    315,
    311,
    310,
    288,
    6,
    25,
    305,
    292,
    297,
    39,
    358,
    355,
    333,
    7,
    26,
    350,
    337,
    342,
    46,
    391,
    387,
    386,
    364,
    362,
    8,
    363,
    27,
    381,
    368,
    373,
    287,
    441,
    435,
    434,
    412,
    410,
    9,
    411,
    28,
    429,
    416,
    421,
    450,
    446,
    445,
    362,
    479,
    475,
    471,
    332,
    488,
    484,
    483,
    111,
    514,
    508,
    507,
    523,
    518,
    95,
    545,
    543,
    542,
    103,
    554,
    549,
    81,
    576,
    574,
    573,
    89,
    585,
    580,
    67,
    611,
    605,
    604,
    620,
    616,
    615,
    53
]

def eval_node(expr, state, cache):
    if expr in cache:
        return cache[expr]
    node = NODES[expr]
    op = node['op']
    if op == 'const':
        value = bool(node['value'])
    elif op == 'input':
        value = bool((state >> node['index']) & 1)
    elif op == 'not':
        value = not eval_node(node['arg'], state, cache)
    elif op == 'and':
        value = all(eval_node(arg, state, cache) for arg in node['args'])
    elif op == 'or':
        value = any(eval_node(arg, state, cache) for arg in node['args'])
    elif op == 'xor':
        a, b = node['args']
        value = eval_node(a, state, cache) ^ eval_node(b, state, cache)
    else:
        raise ValueError(op)
    cache[expr] = value
    return value

def outputs_for_state(state):
    cache = {}
    return [1 if eval_node(expr, state, cache) else 0 for expr in OUTPUTS]

if __name__ == '__main__':
    import sys
    for text in sys.argv[1:] or ['0']:
        state = int(text, 0)
        bits = outputs_for_state(state)
        data = bytearray((len(bits) + 7) // 8)
        for idx, bit in enumerate(bits):
            if bit:
                data[idx // 8] |= 1 << (idx % 8)
        print(f'0x{state:08x} ' + data.hex())
