-- ============================================================
-- schema.sql · 由线上 nutrition D1 权威 dump 生成（2026-12-15）
-- 来源：SELECT type,name,sql FROM sqlite_master WHERE sql IS NOT NULL
--       AND name NOT LIKE 'sqlite_%' ORDER BY table,index,other,name
-- 对象数：103（跳过 sqlite_* 自动生成索引：0）
-- ============================================================

-- TABLE: _cf_KV
CREATE TABLE _cf_KV (
        key TEXT PRIMARY KEY,
        value BLOB
      ) WITHOUT ROWID;

-- TABLE: bmi_records
CREATE TABLE bmi_records (
  id          TEXT PRIMARY KEY,
  user_id     TEXT NOT NULL,
  record_date TEXT NOT NULL,
  height_cm   REAL NOT NULL,
  weight_kg   REAL NOT NULL,
  bmi         REAL NOT NULL,
  category    TEXT NOT NULL,
  note        TEXT,
  created_at  TEXT NOT NULL
);

-- TABLE: care_audit_log
CREATE TABLE care_audit_log (   id          TEXT PRIMARY KEY NOT NULL,   actor_id    TEXT,   action      TEXT NOT NULL,   target_type TEXT NOT NULL,   target_id   TEXT NOT NULL,   detail      TEXT,   created_at  TEXT NOT NULL DEFAULT (datetime('now')) );

-- TABLE: care_family_links
CREATE TABLE care_family_links (   id          TEXT PRIMARY KEY NOT NULL,   client_id   TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,   family_id   TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,   invited_by  TEXT NOT NULL,   verified    INTEGER NOT NULL DEFAULT 0 CHECK (verified IN (0,1)),   created_at  TEXT NOT NULL DEFAULT (datetime('now')),   CHECK (client_id <> family_id) );

-- TABLE: care_invite_tokens
CREATE TABLE care_invite_tokens (   id          TEXT PRIMARY KEY NOT NULL,   client_id   TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,   token_hash  TEXT NOT NULL,   expires_at  TEXT NOT NULL,   used_at     TEXT,   created_at  TEXT NOT NULL DEFAULT (datetime('now')) );

-- TABLE: care_otp_tokens
CREATE TABLE care_otp_tokens (
  id         TEXT PRIMARY KEY NOT NULL,
  user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  purpose    TEXT NOT NULL CHECK (purpose IN ('satisfaction')),
  code_hash  TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  used_at    TEXT,
  attempts   INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- TABLE: care_relationships
CREATE TABLE care_relationships (   id            TEXT PRIMARY KEY NOT NULL,   caregiver_id  TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,   client_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,   started_at    TEXT NOT NULL,   ended_at      TEXT,   status        TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','ended','pending')),   created_at    TEXT NOT NULL DEFAULT (datetime('now')),   CHECK (caregiver_id <> client_id),   CHECK (ended_at IS NULL OR ended_at >= started_at),   CHECK (status <> 'ended' OR ended_at IS NOT NULL) );

-- TABLE: care_satisfaction
CREATE TABLE care_satisfaction (   id               TEXT PRIMARY KEY NOT NULL,   relationship_id  TEXT NOT NULL REFERENCES care_relationships(id) ON DELETE CASCADE,   submitter_id     TEXT NOT NULL,   submitter_role   TEXT NOT NULL CHECK (submitter_role IN ('client','family')),   score            INTEGER CHECK (score IS NULL OR (score BETWEEN 1 AND 5)),   tags             TEXT,   submitted_at     TEXT NOT NULL DEFAULT (datetime('now')),   confirmed_at     TEXT );

-- TABLE: care_share_analysis
CREATE TABLE care_share_analysis (   id           TEXT PRIMARY KEY NOT NULL,   share_id     TEXT NOT NULL REFERENCES care_share_links(id) ON DELETE CASCADE,   model        TEXT NOT NULL,   payload_hash TEXT NOT NULL,   content      TEXT NOT NULL,   created_at   TEXT NOT NULL DEFAULT (datetime('now')) );

-- TABLE: care_share_links
CREATE TABLE care_share_links (   id              TEXT PRIMARY KEY NOT NULL,   client_id       TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,   created_by      TEXT NOT NULL,   token_hash      TEXT NOT NULL,   date_from       TEXT NOT NULL,   date_to         TEXT NOT NULL,   recipient_hint  TEXT,   recipient_phone TEXT,   verified_at     TEXT,   expires_at      TEXT NOT NULL,   revoked_at      TEXT,   first_viewed_at TEXT,   view_count      INTEGER NOT NULL DEFAULT 0,   created_at      TEXT NOT NULL DEFAULT (datetime('now')),   CHECK (date_to >= date_from),   CHECK (julianday(date_to) - julianday(date_from) <= 90) );

-- TABLE: classics_meta
CREATE TABLE classics_meta (
  book_title TEXT PRIMARY KEY,
  book_url TEXT NOT NULL,
  link_type TEXT NOT NULL,
  kind TEXT NOT NULL,
  seq INTEGER NOT NULL
);

-- TABLE: diary_texts
CREATE TABLE diary_texts (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  content TEXT,
  record_date TEXT,
  is_public INTEGER DEFAULT 0,
  status INTEGER DEFAULT 1,
  created_at TEXT
, recorded_by  TEXT, content_hash TEXT);

-- TABLE: diet_logs
CREATE TABLE diet_logs (
  id         TEXT PRIMARY KEY NOT NULL,
  user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  log_date   TEXT NOT NULL,
  meal       TEXT NOT NULL CHECK (meal IN ('breakfast','lunch','dinner','snack')),
  food_id    TEXT REFERENCES foods(id),
  recipe_id  TEXT REFERENCES recipes(id),
  amount_g   REAL NOT NULL,
  note       TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')), recorded_by  TEXT,
  CHECK ((food_id IS NOT NULL) <> (recipe_id IS NOT NULL))
);

-- TABLE: five_elements_records
CREATE TABLE five_elements_records (
  id          TEXT PRIMARY KEY,
  user_id     TEXT NOT NULL,
  record_date TEXT NOT NULL,
  jin         INTEGER DEFAULT 0,
  mu          INTEGER DEFAULT 0,
  shui        INTEGER DEFAULT 0,
  huo         INTEGER DEFAULT 0,
  tu          INTEGER DEFAULT 0,
  result_text TEXT,
  created_at  TEXT NOT NULL
);

-- TABLE: five_type_quiz
CREATE TABLE five_type_quiz (
  id          TEXT PRIMARY KEY,
  user_id     TEXT NOT NULL,
  record_date TEXT NOT NULL,
  answers     TEXT NOT NULL,        -- JSON: {"q1":"A","q2":"C",...}
  result_text TEXT,                 -- 统计结果，如 木型3 火型2 ...
  created_at  TEXT NOT NULL
);

-- TABLE: food_citations
CREATE TABLE food_citations (
  id TEXT PRIMARY KEY,
  food_id TEXT NOT NULL,
  book_title TEXT NOT NULL,
  book_url TEXT NOT NULL,
  link_type TEXT NOT NULL,
  quote TEXT NOT NULL,
  quote_hash TEXT NOT NULL,
  prop TEXT,
  flavor TEXT
);

-- TABLE: food_images
CREATE TABLE food_images (   id TEXT PRIMARY KEY, food_id TEXT NOT NULL REFERENCES foods(id) ON DELETE CASCADE,   image_url TEXT NOT NULL, sort_order INTEGER NOT NULL DEFAULT 0, is_primary INTEGER NOT NULL DEFAULT 0,   width INTEGER, height INTEGER, created_at TEXT NOT NULL DEFAULT (datetime('now')) );

-- TABLE: food_images_url_backup_20261214
CREATE TABLE food_images_url_backup_20261214(
  id TEXT,
  image_url TEXT
);

-- TABLE: food_nutrients
CREATE TABLE food_nutrients (   food_id TEXT NOT NULL REFERENCES foods(id) ON DELETE CASCADE,   nutrient_id INTEGER NOT NULL REFERENCES nutrients(id),   amount_per_100g REAL,   PRIMARY KEY (food_id, nutrient_id) );

-- TABLE: food_reactions
CREATE TABLE food_reactions (
  id TEXT PRIMARY KEY,
  food_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('like','dislike','favorite')),
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  UNIQUE(food_id, user_id, kind)
);

-- TABLE: food_relations
CREATE TABLE food_relations (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  food_id TEXT NOT NULL,
  rel_type TEXT NOT NULL DEFAULT 'favorite',  -- favorite/taboo/system
  source TEXT,                                -- customer/system（区分旧站两表）
  created_at TEXT
);

-- TABLE: foods
CREATE TABLE foods (   id TEXT PRIMARY KEY, name TEXT, name_en TEXT, category TEXT, brand TEXT, edible_portion REAL,   group_id TEXT, description TEXT, tcm_nature TEXT, aliases TEXT, effect_note TEXT,   good_time TEXT, bad_time TEXT, collect_time TEXT,   source TEXT NOT NULL DEFAULT 'user' CHECK (source IN ('official','user','import')),   status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','rejected')),   created_by TEXT REFERENCES users(id), reviewed_by TEXT REFERENCES users(id), reviewed_at TEXT,   created_at TEXT NOT NULL DEFAULT (datetime('now')), updated_at TEXT , tcm_prop TEXT, tcm_flavor TEXT, tcm_meridian TEXT, tcm_parsed INTEGER NOT NULL DEFAULT 0, tcm_category TEXT, ndb_number TEXT);

-- TABLE: health_plan_metrics
CREATE TABLE health_plan_metrics (
  plan_id     TEXT NOT NULL REFERENCES health_plans(id) ON DELETE CASCADE,
  metric_code TEXT NOT NULL,
  value       REAL NOT NULL,
  PRIMARY KEY (plan_id, metric_code)
);

-- TABLE: health_plans
CREATE TABLE health_plans (
  id      TEXT PRIMARY KEY,
  code    TEXT NOT NULL UNIQUE,
  title   TEXT NOT NULL,
  summary TEXT,
  status  TEXT NOT NULL DEFAULT 'active'
);

-- TABLE: health_targets
CREATE TABLE health_targets (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  target_name TEXT,
  weight_beginning REAL,
  target_weight REAL,
  target_days INTEGER,
  target_energy REAL,
  target_type TEXT,
  state INTEGER DEFAULT 1,
  created_at TEXT
);

-- TABLE: identity_types
CREATE TABLE identity_types (
  code        TEXT PRIMARY KEY NOT NULL,
  label       TEXT NOT NULL,
  description TEXT,
  sort_order  INTEGER NOT NULL DEFAULT 0,
  created_at  TEXT NOT NULL DEFAULT (datetime('now'))
);

-- TABLE: illness_results
CREATE TABLE illness_results (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  record_date TEXT,
  illness_name TEXT,
  created_at TEXT
);

-- TABLE: inspection_records
CREATE TABLE inspection_records (
  id          TEXT PRIMARY KEY,
  user_id     TEXT NOT NULL,
  record_date TEXT NOT NULL,
  category    TEXT,                 -- 望神/望色/望形态/望舌/望皮肤 等
  data        TEXT,                 -- JSON: {"q_id":"选项文字", ...}
  note        TEXT,
  created_at  TEXT NOT NULL
);

-- TABLE: living_records
CREATE TABLE living_records (
  id            TEXT PRIMARY KEY,
  user_id       TEXT NOT NULL,
  record_date   TEXT NOT NULL,
  qichuang      TEXT,
  shuimian_shichang TEXT,
  data          TEXT,
  note          TEXT,
  created_at    TEXT NOT NULL
, recorded_by  TEXT, content_hash TEXT);

-- TABLE: menstrual_records
CREATE TABLE menstrual_records (
  id          TEXT PRIMARY KEY,
  user_id     TEXT NOT NULL,
  start_date  TEXT NOT NULL,
  end_date    TEXT,
  flow        TEXT,                 -- 超多/稍多/正常/稍少
  color       TEXT,                 -- 超深/深色/正常/浅色
  texture     TEXT,                 -- 超浓/稍浓/正常/稍稀
  pain        TEXT,                 -- 剧痛/非常痛/很疼/稍疼
  symptoms    TEXT,                 -- JSON 数组：发热/烦躁/头疼/水肿...
  note        TEXT,
  created_at  TEXT NOT NULL
);

-- TABLE: nutrients
CREATE TABLE nutrients (   id INTEGER PRIMARY KEY, code TEXT NOT NULL UNIQUE, name TEXT NOT NULL, unit TEXT NOT NULL,   category TEXT NOT NULL CHECK (category IN ('macro','mineral','vitamin','other')),   sort_order INTEGER NOT NULL DEFAULT 0, is_compare_default INTEGER NOT NULL DEFAULT 0 );

-- TABLE: password_reset_tokens
CREATE TABLE password_reset_tokens (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  token_hash TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  used_at INTEGER,
  created_at TEXT NOT NULL,
  FOREIGN KEY (user_id) REFERENCES users(id)
);

-- TABLE: payments
CREATE TABLE payments (   id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id),   plan_code TEXT NOT NULL REFERENCES plans(code), amount_cents INTEGER NOT NULL,   currency TEXT NOT NULL DEFAULT 'CNY',   provider TEXT NOT NULL CHECK (provider IN ('alipay','wechat','stripe','paypal')),   provider_txn_id TEXT,   status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','paid','failed','refunded')),   paid_at TEXT, raw_payload TEXT, created_at TEXT NOT NULL DEFAULT (datetime('now')) );

-- TABLE: physique_survey_records
CREATE TABLE physique_survey_records (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  submit_date TEXT,
  tizhi_pinghe REAL, tizhi_qixu REAL, tizhi_yangxu REAL, tizhi_yinxu REAL,
  tizhi_tanshi REAL, tizhi_shire REAL, tizhi_xueyu REAL, tizhi_qiyu REAL,
  tizhi_tebing REAL,
  answers TEXT,      -- 66题答案 JSON
  created_at TEXT
);

-- TABLE: plans
CREATE TABLE plans (   code TEXT PRIMARY KEY, name TEXT NOT NULL, price_cents INTEGER NOT NULL,   currency TEXT NOT NULL DEFAULT 'CNY', duration_days INTEGER NOT NULL,   is_active INTEGER NOT NULL DEFAULT 1, sort_order INTEGER NOT NULL DEFAULT 0 );

-- TABLE: pub_consilia_type
CREATE TABLE pub_consilia_type (
  "id" TEXT,
  "name" TEXT
);

-- TABLE: pub_country_code
CREATE TABLE pub_country_code (
  "id" TEXT,
  "enname" TEXT,
  "cnname" TEXT,
  "telcode" TEXT,
  "state" REAL,
  "sorts" REAL
);

-- TABLE: pub_disease
CREATE TABLE pub_disease (
  "id" TEXT,
  "attribute_name" TEXT,
  "vitality_desc" TEXT,
  "body_desc" TEXT,
  "skin_desc" TEXT,
  "hair_desc" TEXT,
  "eye_desc" TEXT,
  "mouth_desc" TEXT,
  "fitness_desc" TEXT,
  "muscle_desc" TEXT,
  "bone_desc" TEXT,
  "intestines_desc" TEXT,
  "viscera_desc" TEXT,
  "blood_desc" TEXT,
  "create_time" TEXT
);

-- TABLE: pub_disease_list
CREATE TABLE pub_disease_list (
  "id" TEXT,
  "name" TEXT,
  "desc" TEXT,
  "nutrient" TEXT,
  "create_time" TEXT
);

-- TABLE: pub_energy_const
CREATE TABLE pub_energy_const (
  "id" TEXT,
  "energy_constant" REAL,
  "weight_constant" REAL,
  "height_constant" REAL,
  "age_constant" REAL,
  "energy_unit" TEXT,
  "energy_level" REAL,
  "type" REAL
);

-- TABLE: pub_menu_cat
CREATE TABLE pub_menu_cat (
  "id" TEXT,
  "categories" TEXT,
  "create_time" TEXT
);

-- TABLE: pub_nutrient_dri
CREATE TABLE "pub_nutrient_dri" (
  id            TEXT PRIMARY KEY NOT NULL,
  standard      TEXT NOT NULL,
  nutrient_code TEXT NOT NULL,
  gender        TEXT,
  age_min       INTEGER NOT NULL,
  age_max       INTEGER,
  age_unit      TEXT NOT NULL DEFAULT 'year'
                CHECK (age_unit IN ('month','year')),
  life_stage    TEXT NOT NULL DEFAULT 'normal'
                CHECK (life_stage IN ('normal','preg_1','preg_2','preg_3','lactation','pregnancy')),
  metric        TEXT NOT NULL
                CHECK (metric IN ('EAR','RNI','AI','PI','UL','AMDR')),
  value         TEXT NOT NULL,
  value_min     REAL,
  value_max     REAL,
  unit          TEXT NOT NULL,
  basis         TEXT,
  source_table  TEXT,
  source_url    TEXT,
  note          TEXT,
  created_at    TEXT NOT NULL DEFAULT (datetime('now'))
);

-- TABLE: pub_nutrient_ref
CREATE TABLE pub_nutrient_ref (
  "id" REAL,
  "agestart" TEXT,
  "ageend" TEXT,
  "sex" TEXT,
  "persontype" TEXT,
  "Water_g" REAL,
  "Carbohydrt_g" REAL,
  "Fiber_TD_g" REAL,
  "Protein_g" REAL,
  "Cholestrl_mg" REAL,
  "Calcium_mg" REAL,
  "Copper_mg" REAL,
  "Iron_mg" REAL,
  "Magnesium_mg" REAL,
  "Phosphorus_mg" REAL,
  "Selenium_mcg" REAL,
  "Zinc_mg" REAL,
  "Retinol_mcg" REAL,
  "Vit_C_mg" REAL,
  "Vit_D_mcg" REAL,
  "Vit_E_mg" REAL,
  "Vit_K_mcg" REAL,
  "Thiamin_mg" REAL,
  "Riboflavin_mg" REAL,
  "Niacin_mg" REAL,
  "Vit_B6_mg" REAL,
  "Folate_Tot_mcg" REAL,
  "Vit_B12_mcg" REAL,
  "Panto_Acid_mg" REAL,
  "Choline_Tot_mg" REAL
);

-- TABLE: pub_sport
CREATE TABLE pub_sport (
  "id" TEXT,
  "name" TEXT,
  "unit" TEXT,
  "type" REAL
);

-- TABLE: pub_tongue
CREATE TABLE pub_tongue (
  "id" TEXT,
  "title" TEXT,
  "picture" TEXT,
  "content" TEXT,
  "create_time" TEXT
);

-- TABLE: recipe_items
CREATE TABLE recipe_items (   id TEXT PRIMARY KEY, recipe_id TEXT NOT NULL REFERENCES recipes(id) ON DELETE CASCADE,   food_id TEXT NOT NULL REFERENCES foods(id), amount_g REAL NOT NULL,   sort_order INTEGER NOT NULL DEFAULT 0 );

-- TABLE: recipes
CREATE TABLE recipes (   id TEXT PRIMARY KEY, title TEXT NOT NULL, author_id TEXT REFERENCES users(id), description TEXT,   servings REAL NOT NULL DEFAULT 1,   status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','rejected')),   reviewed_by TEXT REFERENCES users(id), reviewed_at TEXT,   created_at TEXT NOT NULL DEFAULT (datetime('now')) );

-- TABLE: recommendations
CREATE TABLE recommendations (
  id          TEXT PRIMARY KEY,
  user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  plan_id     TEXT NOT NULL REFERENCES health_plans(id),
  score       REAL NOT NULL,
  scores_json TEXT NOT NULL,
  input_json  TEXT NOT NULL,
  created_at  TEXT NOT NULL DEFAULT (datetime('now'))
);

-- TABLE: smelling_records
CREATE TABLE smelling_records (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  tid TEXT,
  title TEXT,
  file_url TEXT,
  video_url TEXT,
  record_date TEXT,
  created_at TEXT
);

-- TABLE: sport_log_items
CREATE TABLE sport_log_items (
  id TEXT PRIMARY KEY,
  log_id TEXT NOT NULL,
  sport_id TEXT,
  mins INTEGER,
  item_type TEXT,
  created_at TEXT
);

-- TABLE: sport_logs
CREATE TABLE sport_logs (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  record_date TEXT,
  created_at TEXT
);

-- TABLE: subscriptions
CREATE TABLE subscriptions (   id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,   plan_code TEXT NOT NULL REFERENCES plans(code), started_at TEXT NOT NULL, expires_at TEXT NOT NULL,   status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','expired','cancelled')),   created_at TEXT NOT NULL DEFAULT (datetime('now')) );

-- TABLE: symptom_records
CREATE TABLE symptom_records (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  record_date TEXT,
  symptom TEXT,
  internal TEXT,
  surgery TEXT,
  diy TEXT,
  created_at TEXT
, recorded_by  TEXT);

-- TABLE: user_metrics
CREATE TABLE user_metrics (
  id          TEXT PRIMARY KEY,
  user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  metric_code TEXT NOT NULL,
  value       REAL NOT NULL,
  measured_at TEXT NOT NULL,
  created_at  TEXT NOT NULL DEFAULT (datetime('now'))
);

-- TABLE: users
CREATE TABLE users (   id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, display_name TEXT, password_hash TEXT,   role TEXT NOT NULL DEFAULT 'member' CHECK (role IN ('internal','member','admin')),   status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled')),   created_at TEXT NOT NULL DEFAULT (datetime('now')) , token_version INTEGER NOT NULL DEFAULT 0, nickname TEXT, last_login_at TEXT, birth_date TEXT, gender TEXT, life_stage TEXT NOT NULL DEFAULT 'normal', region TEXT NOT NULL DEFAULT 'CN', identity_code TEXT NOT NULL DEFAULT 'member', bio TEXT);

-- TABLE: vital_records
CREATE TABLE vital_records (
  id          TEXT PRIMARY KEY,
  user_id     TEXT NOT NULL,
  record_date TEXT NOT NULL,
  record_time TEXT,
  tiwen       REAL,
  shousuoya   INTEGER,
  shuzhangya  INTEGER,
  xuetang     REAL,
  zongdanguchun REAL,
  ganyousanzhi  REAL,
  xinlv       INTEGER,
  huxi        INTEGER,
  feihuoliang INTEGER,
  niaodanbai  REAL,
  xuehongdanbai REAL,
  niaosuan    REAL,
  shuimian    INTEGER,
  note        TEXT,
  created_at  TEXT NOT NULL
, shenshui REAL, qianshui REAL, qingxing REAL, bushu REAL, gongli REAL, kaluli REAL, alt REAL, ast REAL, sl REAL, alp REAL, ggt REAL, che REAL, urea REAL, crea REAL, bunc REAL, ca REAL, co2 REAL, k REAL, na REAL, cl REAL, alb REAL, crp REAL, wbc REAL, neut REAL, lympy REAL, mono REAL, eo REAL, baso REAL, neut2 REAL, lympy2 REAL, mono2 REAL, eo2 REAL, baso2 REAL, rbc REAL, hgb REAL, hct REAL, mcv REAL, mch REAL, mchc REAL, rowsd REAL, rowcy REAL, plt REAL, pdw REAL, mpv REAL, recorded_by  TEXT);

-- INDEX: idx_analysis_share
CREATE INDEX idx_analysis_share ON care_share_analysis (share_id, created_at);

-- INDEX: idx_audit_actor
CREATE INDEX idx_audit_actor  ON care_audit_log (actor_id, created_at);

-- INDEX: idx_audit_target
CREATE INDEX idx_audit_target ON care_audit_log (target_type, target_id, created_at);

-- INDEX: idx_bmi_user_date
CREATE INDEX idx_bmi_user_date ON bmi_records(user_id, record_date DESC);

-- INDEX: idx_care_rel_active
CREATE UNIQUE INDEX idx_care_rel_active   ON care_relationships (caregiver_id, client_id) WHERE status = 'active';

-- INDEX: idx_care_rel_caregiver
CREATE INDEX idx_care_rel_caregiver ON care_relationships (caregiver_id, status);

-- INDEX: idx_care_rel_client
CREATE INDEX idx_care_rel_client    ON care_relationships (client_id, status);

-- INDEX: idx_diary_recorded_by
CREATE INDEX idx_diary_recorded_by  ON diary_texts (recorded_by, record_date);

-- INDEX: idx_dl_user_date
CREATE INDEX idx_dl_user_date ON diet_logs(user_id, log_date);

-- INDEX: idx_dri_lookup
CREATE INDEX idx_dri_lookup ON pub_nutrient_dri(
  standard, nutrient_code, gender, age_min, age_max, age_unit, life_stage
);

-- INDEX: idx_dri_unique
CREATE UNIQUE INDEX idx_dri_unique ON pub_nutrient_dri(
  standard, nutrient_code, COALESCE(gender, ''),
  age_min, age_max, age_unit, life_stage, metric
);

-- INDEX: idx_family_link_family
CREATE INDEX idx_family_link_family ON care_family_links (family_id, verified);

-- INDEX: idx_family_link_unique
CREATE UNIQUE INDEX idx_family_link_unique ON care_family_links (client_id, family_id);

-- INDEX: idx_fc_food
CREATE INDEX idx_fc_food ON food_citations(food_id);

-- INDEX: idx_fi_food
CREATE INDEX idx_fi_food ON food_images(food_id);

-- INDEX: idx_five_user_date
CREATE INDEX idx_five_user_date ON five_elements_records(user_id, record_date DESC);

-- INDEX: idx_fn_nutrient
CREATE INDEX idx_fn_nutrient ON food_nutrients(nutrient_id);

-- INDEX: idx_foods_category
CREATE INDEX idx_foods_category ON foods(category);

-- INDEX: idx_foods_group
CREATE INDEX idx_foods_group ON foods(group_id);

-- INDEX: idx_foods_name
CREATE INDEX idx_foods_name ON foods(name);

-- INDEX: idx_foods_status
CREATE INDEX idx_foods_status ON foods(status);

-- INDEX: idx_fr_food
CREATE INDEX idx_fr_food ON food_reactions(food_id, kind);

-- INDEX: idx_fr_user
CREATE INDEX idx_fr_user ON food_reactions(user_id, kind, created_at DESC);

-- INDEX: idx_ftq_user_date
CREATE INDEX idx_ftq_user_date ON five_type_quiz(user_id, record_date DESC);

-- INDEX: idx_insp_user_date
CREATE INDEX idx_insp_user_date ON inspection_records(user_id, record_date DESC);

-- INDEX: idx_invite_client
CREATE INDEX idx_invite_client ON care_invite_tokens (client_id, expires_at);

-- INDEX: idx_invite_token_hash
CREATE UNIQUE INDEX idx_invite_token_hash ON care_invite_tokens (token_hash);

-- INDEX: idx_living_recorded_by
CREATE INDEX idx_living_recorded_by ON living_records (recorded_by, record_date);

-- INDEX: idx_living_user_date
CREATE INDEX idx_living_user_date ON living_records(user_id, record_date DESC);

-- INDEX: idx_men_user_date
CREATE INDEX idx_men_user_date ON menstrual_records(user_id, start_date DESC);

-- INDEX: idx_otp_user
CREATE INDEX idx_otp_user ON care_otp_tokens (user_id, purpose, created_at);

-- INDEX: idx_pay_txn
CREATE UNIQUE INDEX idx_pay_txn ON payments(provider, provider_txn_id) WHERE provider_txn_id IS NOT NULL;

-- INDEX: idx_pay_user
CREATE INDEX idx_pay_user ON payments(user_id, created_at DESC);

-- INDEX: idx_prt_hash
CREATE INDEX idx_prt_hash ON password_reset_tokens(token_hash);

-- INDEX: idx_prt_user
CREATE INDEX idx_prt_user ON password_reset_tokens(user_id);

-- INDEX: idx_rec_user
CREATE INDEX idx_rec_user ON recommendations(user_id, created_at DESC);

-- INDEX: idx_recipes_status
CREATE INDEX idx_recipes_status ON recipes(status);

-- INDEX: idx_ri_recipe
CREATE INDEX idx_ri_recipe ON recipe_items(recipe_id);

-- INDEX: idx_satisfaction_once
CREATE UNIQUE INDEX idx_satisfaction_once ON care_satisfaction (relationship_id, submitter_id);

-- INDEX: idx_satisfaction_rel
CREATE INDEX idx_satisfaction_rel ON care_satisfaction (relationship_id);

-- INDEX: idx_share_client
CREATE INDEX idx_share_client ON care_share_links (client_id, expires_at);

-- INDEX: idx_share_token
CREATE UNIQUE INDEX idx_share_token ON care_share_links (token_hash);

-- INDEX: idx_sub_user
CREATE INDEX idx_sub_user ON subscriptions(user_id, expires_at DESC);

-- INDEX: idx_um_user
CREATE INDEX idx_um_user ON user_metrics(user_id, metric_code, measured_at DESC);

-- INDEX: idx_users_nickname
CREATE UNIQUE INDEX idx_users_nickname ON users(nickname) WHERE nickname IS NOT NULL;

-- INDEX: idx_users_role
CREATE INDEX idx_users_role ON users(role);

-- INDEX: idx_vital_user_date
CREATE INDEX idx_vital_user_date ON vital_records(user_id, record_date DESC);
